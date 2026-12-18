/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "test/runner_timing.h"
#include "test/test_group_selector.h"
#include "test/test_home_isolation.h"
#include "test/test_verdict_json.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "kernel/command_registry.h"
#include "platform/os_proc.h"
#include "platform/file_metadata.h"
#include "platform/glob_match.h"
#include "platform/path_compat.h"
#include "platform/state_root.h"
#include "test_group_catalog.h"
#include "test_group_weights.h"
#include "dev_proof.h"
#include "util/clientversion.h"
#include "util/util.h"
#include "util/spawn.h"
#include "json/json.h"

#include <errno.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#if defined(__linux__)
#include "test/test_scratch_reap.h"
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/resource.h>
#endif
#if !defined(_WIN32)
#include <sys/wait.h>
#endif
#include <unistd.h>

extern bool proof_retry_fixture_capture(const char *, const char *, char *, size_t, bool);
extern bool proof_retry_fixture_check(const char *, bool);
extern bool proof_retry_fixture_edges(void);

/* The list tool the Makefile builds beside the test binaries. This calls the
 * host tool, not the dev.test.groups leaf: Make-time group selection must run
 * without the command registry or a built node, and both run one body
 * (tgl_run), the leaf being verified end to end in test_test_group_list. */
#define TGS_LIST "build/bin/test-group-list"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#if defined(_WIN32)
/* The UCRT _pclose() returns the child's raw exit code, not a wait(2)
 * status word; map the two macros onto that honestly. popen() routes
 * through cmd.exe, which cannot run the POSIX test-group-list driver,
 * so commands are re-dispatched through the MSYS2 sh on the lane's PATH.
 * The command strings in this file carry no double quotes. */
#define WIFEXITED(s) ((s) >= 0)
#define WEXITSTATUS(s) (s)
static const char *tgs_wrap_command(const char *command, char *buf,
                                    size_t cap)
{
    if (strchr(command, '"')) {
        fprintf(stderr, "selector: double quote in Windows shell command\n");
        return NULL;
    }
    int n = snprintf(buf, cap, "sh -c \"%s\"", command);
    if (n < 0 || (size_t)n >= cap)
        return NULL;
    return buf;
}
#endif

/* These fixtures need real executables; Darwin keeps them under /usr/bin. */
static const char *tgs_fixture_executable(const char *usr, const char *bin)
{
#if defined(_WIN32)
    /* Commands run through MSYS sh; native access cannot resolve its paths. */
    (void)usr;
    return bin;
#else
    if (access(usr, X_OK) == 0) return usr;
    return access(bin, X_OK) == 0 ? bin : NULL;
#endif
}

static int capture_command(const char *command, char *out, size_t cap)
{
    if (!command || !out || cap == 0)
        return -1;
    out[0] = '\0';
#if defined(_WIN32)
    char wrapped[4096];
    command = tgs_wrap_command(command, wrapped, sizeof(wrapped));
    if (!command)
        return -1;
#endif
    FILE *pipe = popen(command, "r");
    if (!pipe)
        return -1;
    size_t used = 0;
    unsigned char chunk[4096];
    for (;;) {
        size_t got = fread(chunk, 1, sizeof(chunk), pipe);
        size_t room = cap - used - 1;
        size_t keep = got < room ? got : room;
        if (keep > 0) {
            memcpy(out + used, chunk, keep);
            used += keep;
        }
        if (got == 0)
            break;
    }
    out[used] = '\0';
    int status = pclose(pipe);
    if (status < 0 || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

/* Shared with the real-root observation probes. Snapshot the same compiler
 * inputs as the proof generation (current test epochs only). Preserve source
 * and depfile mtimes for the cache freshness check. Never link live inodes or
 * import the shared index, lint objects or historical epochs. */
bool test_nested_runner_inventory(const char *root);
bool test_nested_runner_inventory(const char *root)
{
    char command[PATH_MAX + 1024], out[4096];
    if (!root[0] || strpbrk(root, "'\"\r\n")) return false;
    /* Disable splitting and globbing so $dst stays one argument even with
     * spaces or metacharacters, without nested quotes in sh -c. */
    int n = snprintf(command, sizeof(command),
        "set -ef; IFS=; dst='%s'; "
        "cp -pR core engine contexts cognition platform apps tools tests docs vendor Makefile $dst/; "
        "mkdir -p $dst/build; "
        "if test -d build/gen; then cp -pR build/gen $dst/build/; fi; "
        "for obj in build/test-obj build/test-rel-obj; do "
        "test -f $obj/.current-epoch || continue; "
        "mkdir -p $dst/$obj; cp -p $obj/.current-epoch $dst/$obj/; "
        "epoch=$(cat $dst/$obj/.current-epoch); "
        "case $epoch in ''|*[!0-9a-f]*) exit 1;; esac; "
        "find $obj/epochs/$epoch -type f -name '*.d' -print >> $dst/deps; "
        "done; test -s $dst/deps; "
        "tar --format=pax -cf $dst/deps.tar -T $dst/deps; "
        "tar -xf $dst/deps.tar -C $dst", root);
    return n > 0 && (size_t)n < sizeof(command) &&
           capture_command(command, out, sizeof(out)) == 0;
}

/* Nested runners write to this process's private timing directory. */
static char g_tgs_timing_dir[PATH_MAX];

static bool selector_timing_dir_init(void)
{
    test_make_tmpdir(g_tgs_timing_dir, sizeof(g_tgs_timing_dir),
                     "tgs_timing", "private");
    return g_tgs_timing_dir[0] != '\0' &&
#if defined(_WIN32)
           _putenv_s("ZCL_TEST_TIMING_DIR", g_tgs_timing_dir) == 0;
#else
           setenv("ZCL_TEST_TIMING_DIR", g_tgs_timing_dir, 1) == 0;
#endif
}

/* Refuse partial reports and reports for more than two nested groups. */
static bool selector_timing_read(struct json_value *out)
{
    char bytes[8192];
    char path[PATH_MAX + 32];
    int pn = snprintf(path, sizeof(path), "%s/last-run.json",
                      g_tgs_timing_dir);
    if (g_tgs_timing_dir[0] == '\0' || pn < 0 || (size_t)pn >= sizeof(path)) {
        fprintf(stderr, "selector: no private timing dir\n");
        return false;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "selector: timing artifact open failed\n");
        return false;
    }
    size_t n = fread(bytes, 1, sizeof(bytes), fp);
    bool complete = !ferror(fp) && feof(fp) && n < sizeof(bytes);
    if (fclose(fp) != 0)
        complete = false;
    if (!complete || !json_read(out, bytes, n) || out->type != JSON_OBJ) {
        fprintf(stderr, "selector: timing artifact incomplete or invalid\n");
        json_free(out);
        return false;
    }
    return true;
}

static bool selector_timing_zero(const struct json_value *row, const char *key)
{
    const struct json_value *v = json_get(row, key);
    return v && v->type == JSON_INT && json_get_int(v) == 0;
}

static bool selector_timing_hex_key(const struct json_value *value)
{
    const char *s = json_get_str(value);
    if (!s || strlen(s) != 64)
        return false;
    for (size_t i = 0; i < 64; i++)
        if (!((s[i] >= '0' && s[i] <= '9') ||
              (s[i] >= 'a' && s[i] <= 'f')))
            return false;
    return true;
}

static void reverse_range(char *b, size_t lo, size_t hi)
{
    while (lo < hi) {
        char t = b[lo];
        b[lo] = b[hi];
        b[hi] = t;
        lo++;
        hi--;
    }
}

/* Left-rotate b[0..n) by k using three reversals. */
static void reverse_rotate(char *b, size_t n, size_t k)
{
    if (n == 0 || k % n == 0)
        return;
    k %= n;
    reverse_range(b, 0, k - 1);
    reverse_range(b, k, n - 1);
    reverse_range(b, 0, n - 1);
}

/* Running state for capture_command_ends: bytes kept in HEAD, and the ring
 * that holds the newest bytes for TAIL. */
struct tgs_ends_state {
    bool head_truncated;
    size_t head_used;
    size_t ring_len;  /* bytes held in the ring */
    size_t ring_head; /* index of the oldest byte once wrapped */
};

static void tgs_ends_head_append(char *head, size_t head_cap,
                                 struct tgs_ends_state *st,
                                 const unsigned char *chunk, size_t got)
{
    size_t room = head_cap - st->head_used - 1;
    if (got > room) st->head_truncated = true;
    size_t keep = got < room ? got : room;
    if (keep > 0) {
        memcpy(head + st->head_used, chunk, keep);
        st->head_used += keep;
    }
}

static void tgs_ends_ring_append(char *tail, size_t ring_cap,
                                 struct tgs_ends_state *st,
                                 const unsigned char *chunk, size_t got)
{
    for (size_t i = 0; i < got; i++) {
        if (st->ring_len < ring_cap) {
            tail[st->ring_len++] = (char)chunk[i];
        } else {
            tail[st->ring_head] = (char)chunk[i];
            st->ring_head = (st->ring_head + 1) % ring_cap;
        }
    }
}

static void tgs_ends_pump(FILE *pipe, char *head, size_t head_cap,
                          char *tail, size_t ring_cap,
                          struct tgs_ends_state *st)
{
    unsigned char chunk[4096];
    for (;;) {
        size_t got = fread(chunk, 1, sizeof(chunk), pipe);
        if (got == 0)
            break;
        tgs_ends_head_append(head, head_cap, st, chunk, got);
        /* Ring-append the same bytes; only the last ring_cap survive. */
        tgs_ends_ring_append(tail, ring_cap, st, chunk, got);
    }
}

/* Capture a bounded HEAD and a bounded TAIL of a command whose total output
 * is unbounded, discarding the middle. Both buffers are NUL-terminated and
 * neither grows with the output. Return value matches capture_command. */
static int capture_command_ends_mode(const char *command, char *head,
    size_t head_cap, char *tail, size_t tail_cap, const char *require_complete)
{
    if (!command || !head || head_cap == 0 || !tail || tail_cap < 2)
        return -1;
    head[0] = '\0';
    tail[0] = '\0';
#if defined(_WIN32)
    char wrapped[4096];
    command = tgs_wrap_command(command, wrapped, sizeof(wrapped));
    if (!command)
        return -1;
#endif
    FILE *pipe = popen(command, "r");
    if (!pipe)
        return -1;
    const size_t ring_cap = tail_cap - 1;
    struct tgs_ends_state st = {0};
    tgs_ends_pump(pipe, head, head_cap, tail, ring_cap, &st);
    head[st.head_used] = '\0';
    /* Rotate the ring into reading order in place (three reversals), so the
     * capture needs no allocation at all. ring_head is non-zero only after
     * the ring wrapped, and then ring_len == ring_cap. */
    if (st.ring_head != 0)
        reverse_rotate(tail, st.ring_len, st.ring_head);
    tail[st.ring_len] = '\0';
    bool read_error = ferror(pipe) != 0;
    int status = pclose(pipe);
    if (require_complete && (st.head_truncated || read_error ||
                             memchr(head, 0, st.head_used))) {
        fprintf(stderr, "%s: incomplete transcript (truncated=%d read_error=%d "
                "kept=%zu bytes), tail:\n%s\n", require_complete,
                st.head_truncated, read_error, st.head_used, tail);
        return -1;
    }
    if (status < 0 || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

static int capture_command_ends(const char *command, char *head,
                                size_t head_cap, char *tail, size_t tail_cap)
{
    return capture_command_ends_mode(command, head, head_cap, tail, tail_cap, NULL);
}

static int test_runner_timing_arithmetic(void)
{
    int failures = 0;
    TEST("runner: monotonic child duration checks subsecond and invalid clocks") {
        struct runner_timing t = {.start_us = 1000000};
        runner_timing_finish(&t, 1423000); ASSERT(t.valid && t.elapsed_ms == 423);
        runner_timing_finish(&t, 1000999); ASSERT(t.valid && t.elapsed_ms == 0);
        runner_timing_finish(&t, 1000000); ASSERT(t.valid && t.elapsed_ms == 0);
        runner_timing_finish(&t, 999999); ASSERT(!t.valid);
        t.start_us = 0; runner_timing_finish(&t, 5); ASSERT(!t.valid);
        t.start_us = -1; runner_timing_finish(&t, INT64_MAX); ASSERT(!t.valid);
        t.start_us = 1; runner_timing_finish(&t, INT64_MAX);
        ASSERT(t.valid && t.elapsed_ms == (INT64_MAX - 1) / 1000);
        FILE *f = tmpfile();
        ASSERT(f != NULL);
        t.start_us = 0; runner_timing_finish(&t, 5);
        runner_timing_interval(f, "test_fixture", "quiet-lint", 1, &t, -1, 9);
        rewind(f);
        char line[256];
        ASSERT(fgets(line, sizeof(line), f) != NULL);
        ASSERT(strstr(line, "phase=quiet-lint attempt=1 clock=monotonic_suite valid=0 start_us=unknown end_us=unknown exit_code=unknown signal=9") != NULL);
        ASSERT(strstr(line, "cpu_valid=0 cpu_user_us=unknown cpu_system_us=unknown") != NULL);
        ASSERT(fclose(f) == 0);
        runner_cpu_set(&t.cpu, 2, 34, 1, 56);
        ASSERT(t.cpu.valid && t.cpu.user_us == 2000034 && t.cpu.system_us == 1000056);
        f = tmpfile(); ASSERT(f != NULL);
        runner_timing_interval(f, "test_fixture", "exclusive", 1, &t, 0, 0);
        rewind(f); ASSERT(fgets(line, sizeof(line), f) != NULL);
        ASSERT(strstr(line, "cpu_valid=1 cpu_user_us=2000034 cpu_system_us=1000056") != NULL);
        ASSERT(fclose(f) == 0);
        runner_cpu_set(&t.cpu, -1, 0, 0, 0); ASSERT(!t.cpu.valid);
        runner_cpu_set(&t.cpu, 0, 1000000, 0, 0); ASSERT(!t.cpu.valid);
        runner_cpu_set(&t.cpu, INT64_MAX, 0, 0, 0); ASSERT(!t.cpu.valid);
        PASS();
    } _test_next:;
    return failures;
}

#if defined(__linux__)
static int test_runner_waited_child_cpu(void)
{
    int failures = 0, status = 0;
    TEST("runner: wait4 includes CPU from a waited descendant") {
        pid_t child = fork(); ASSERT(child >= 0);
        if (child == 0) {
            pid_t nested = fork();
            if (nested < 0) _exit(2);
            if (nested == 0) {
                for (volatile unsigned long i = 0; i < 2000000UL; i++) { }
                _exit(0);
            }
            int s = 0;
            if (waitpid(nested, &s, 0) != nested || !WIFEXITED(s) || WEXITSTATUS(s)) _exit(3);
            struct rusage descendants = {0};
            if (getrusage(RUSAGE_CHILDREN, &descendants) != 0 ||
                (descendants.ru_utime.tv_sec == 0 && descendants.ru_utime.tv_usec == 0 &&
                 descendants.ru_stime.tv_sec == 0 && descendants.ru_stime.tv_usec == 0)) _exit(4);
            _exit(0);
        }
        struct rusage ru = {0};
        ASSERT(wait4(child, &status, 0, &ru) == child);
        ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        struct runner_cpu cpu;
        runner_cpu_set(&cpu, ru.ru_utime.tv_sec, ru.ru_utime.tv_usec,
                       ru.ru_stime.tv_sec, ru.ru_stime.tv_usec);
        ASSERT(cpu.valid && cpu.user_us + cpu.system_us > 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int test_selector_predicate(void)
{
    int failures = 0;
    TEST("test group selector: exact mode cannot widen to a sibling") {
        ASSERT(test_group_selector_matches("test_api", "api", false));
        ASSERT(test_group_selector_matches("test_native_api_contract", "api",
                                           false));
        ASSERT(!test_group_selector_matches("test_api", "api", true));
        ASSERT(test_group_selector_matches("test_api", "test_api", true));
        ASSERT(!test_group_selector_matches("test_native_api_contract",
                                            "test_api", true));
        ASSERT(!test_group_selector_matches("test_api", "", true));
        ASSERT(!test_group_selector_matches(NULL, "test_api", true));
        ASSERT(test_group_selector_matches_exact_set(
            "test_api", "test_hex_codec,test_api"));
        ASSERT(!test_group_selector_matches_exact_set(
            "test_native_api_contract", "test_hex_codec,test_api"));
        PASS();
    } _test_next:;
    return failures;
}


/* ── Assertion-message contract ───────────────────────────────────
 *
 * The FAIL line is the whole diagnosis for most failures, so its shape is
 * a contract rather than cosmetics: it has to name the source position and,
 * for a value comparison, both actual values. A reader who has to reopen the
 * file and add printf calls is paying for a message that was already free.
 *
 * The macros bind their operands to temporaries before comparing, which is
 * also what makes the message trustworthy: each operand is evaluated exactly
 * ONCE, so the value printed is the value the predicate tested. Call sites
 * routinely pass function calls with side effects.
 *
 * Each deliberately failing assertion runs in its own frame (its own
 * `failures` counter and `_test_next` label) with stdout captured, so the
 * FAIL text is inspected here and never reaches the transcript. */

static int g_assert_probe_calls;

static int assert_probe(int value)
{
    g_assert_probe_calls++;
    return value;
}

static const char *assert_probe_str(const char *value)
{
    g_assert_probe_calls++;
    return value;
}

static int probe_failing_assert(void)
{
    int failures = 0;
    ASSERT(assert_probe(0) != 0);
_test_next:;
    return failures;
}

static int probe_failing_assert_eq(void)
{
    int failures = 0;
    ASSERT_EQ(assert_probe(7), assert_probe(9));
_test_next:;
    return failures;
}

static int probe_failing_assert_str_eq(void)
{
    int failures = 0;
    ASSERT_STR_EQ(assert_probe_str("alpha"), assert_probe_str("beta"));
_test_next:;
    return failures;
}

/* A pointer against NULL, and an unsigned lvalue against the integer
 * constant 0, are the two operand shapes that a naive per-operand `auto`
 * binding breaks: the first becomes a pointer/int comparison error, the
 * second loses its constant expression and trips -Wsign-compare under
 * -Werror. Both are ordinary in this suite, so both are compiled here. */
static int probe_failing_assert_eq_pointer(void)
{
    int failures = 0;
    const char *present = "x";
    ASSERT_EQ(present, NULL);
_test_next:;
    return failures;
}

static int probe_failing_assert_eq_unsigned(void)
{
    int failures = 0;
    size_t counted = 3;
    ASSERT_EQ(counted, 0);
_test_next:;
    return failures;
}

static int probe_failing_assert_eq_char(void)
{
    int failures = 0;
    char got = 'a';
    ASSERT_EQ(got, 'b');
_test_next:;
    return failures;
}

static int probe_failing_assert_eq_bool(void)
{
    int failures = 0;
    bool ready = false;
    ASSERT_EQ(ready, true);
_test_next:;
    return failures;
}

/* Run `probe` with stdout redirected into an unnamed temp file and return
 * the harness failure count it reported, leaving what it printed in `out`. */
static int run_capturing_stdout(int (*probe)(void), char *out, size_t cap)
{
    if (!out || cap == 0)
        return -1;
    out[0] = '\0';
    FILE *sink = tmpfile();
    if (!sink)
        return -1;
    fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    if (saved < 0) {
        fclose(sink);
        return -1;
    }
    if (dup2(fileno(sink), STDOUT_FILENO) < 0) {
        close(saved);
        fclose(sink);
        return -1;
    }
    int reported = probe();
    fflush(stdout);
    if (dup2(saved, STDOUT_FILENO) < 0)
        reported = -1;
    close(saved);
    rewind(sink);
    size_t used = fread(out, 1, cap - 1, sink);
    out[used] = '\0';
    fclose(sink);
    return reported;
}

static int test_assert_macros_report_where_and_what(void)
{
    int failures = 0;
    char msg[512];

    TEST("assert macros: operands are evaluated exactly once") {
        g_assert_probe_calls = 0;
        ASSERT_EQ(assert_probe(5), assert_probe(5));   /* passing path */
        ASSERT_EQ(g_assert_probe_calls, 2);

        g_assert_probe_calls = 0;
        ASSERT_STR_EQ(assert_probe_str("same"), assert_probe_str("same"));
        ASSERT_EQ(g_assert_probe_calls, 2);

        g_assert_probe_calls = 0;                      /* failing path */
        ASSERT_EQ(run_capturing_stdout(probe_failing_assert_eq,
                                       msg, sizeof(msg)), 1);
        ASSERT_EQ(g_assert_probe_calls, 2);

        g_assert_probe_calls = 0;
        ASSERT_EQ(run_capturing_stdout(probe_failing_assert_str_eq,
                                       msg, sizeof(msg)), 1);
        ASSERT_EQ(g_assert_probe_calls, 2);
        PASS();
    } _test_next:;
    return failures;
}

static int test_assert_messages_name_file_line_and_values(void)
{
    int failures = 0;
    char msg[512];

    TEST("assert macros: FAIL names file:line and both values") {
        ASSERT_EQ(run_capturing_stdout(probe_failing_assert,
                                       msg, sizeof(msg)), 1);
        ASSERT(strstr(msg, "test_test_group_selector.c:") != NULL);
        ASSERT(strstr(msg, "assert_probe(0) != 0") != NULL);

        ASSERT_EQ(run_capturing_stdout(probe_failing_assert_eq,
                                       msg, sizeof(msg)), 1);
        ASSERT(strstr(msg, "test_test_group_selector.c:") != NULL);
        ASSERT(strstr(msg, "7 != 9") != NULL);

        ASSERT_EQ(run_capturing_stdout(probe_failing_assert_str_eq,
                                       msg, sizeof(msg)), 1);
        ASSERT(strstr(msg, "test_test_group_selector.c:") != NULL);
        ASSERT(strstr(msg, "\"alpha\" != \"beta\"") != NULL);

        /* Pointers cannot be enumerated in a _Generic, so they take the
         * fallback arm; both sides must still print as addresses. */
        ASSERT_EQ(run_capturing_stdout(probe_failing_assert_eq_pointer,
                                       msg, sizeof(msg)), 1);
        ASSERT(strstr(msg, "test_test_group_selector.c:") != NULL);
        ASSERT(strstr(msg, "(nil)") != NULL);
        ASSERT(strstr(msg, "0x") != NULL);

        ASSERT_EQ(run_capturing_stdout(probe_failing_assert_eq_unsigned,
                                       msg, sizeof(msg)), 1);
        ASSERT(strstr(msg, "3 != 0") != NULL);

        ASSERT_EQ(run_capturing_stdout(probe_failing_assert_eq_bool,
                                       msg, sizeof(msg)), 1);
        ASSERT(strstr(msg, "false != true") != NULL);

        /* The printer type comes from the ORIGINAL operand, so a char
         * still renders as a char even though `1 ? c : 'b'` promotes
         * the compared value to int. */
        ASSERT_EQ(run_capturing_stdout(probe_failing_assert_eq_char,
                                       msg, sizeof(msg)), 1);
        ASSERT(strstr(msg, "'a' (97) != 98") != NULL);
        PASS();
    } _test_next:;
    return failures;
}
static int test_tmpdir_recursive_cleanup(void)
{
    int failures = 0;
    TEST("test tmpdir: repeated PID/tag removes nested stale state") {
        char root[PATH_MAX], nested[PATH_MAX], stale[PATH_MAX];
        test_make_tmpdir(root, sizeof(root), "tmpdir_cleanup", "nested");
        int n = snprintf(nested, sizeof(nested), "%s/one", root);
        ASSERT(n > 0 && (size_t)n < sizeof(nested));
        ASSERT(mkdir(nested, 0755) == 0);
        n = snprintf(stale, sizeof(stale), "%s/stale", nested);
        ASSERT(n > 0 && (size_t)n < sizeof(stale));
        FILE *fixture = fopen(stale, "wb");
        ASSERT(fixture != NULL);
        ASSERT(fputs("stale", fixture) >= 0);
        ASSERT(fclose(fixture) == 0);

        test_make_tmpdir(root, sizeof(root), "tmpdir_cleanup", "nested");
        ASSERT(access(root, F_OK) == 0);
        ASSERT(access(nested, F_OK) != 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static int test_cleanup_symlink_boundary(int mode)
{
    int failures = 0;
    char root[PATH_MAX] = {0}, target[PATH_MAX] = {0};
    char link[PATH_MAX] = {0}, sentinel[PATH_MAX] = {0};
    TEST("test cleanup leaves sibling symlink target and sentinel intact") {
        test_make_tmpdir(root, sizeof(root), "cleanup_boundary", "root");
        test_make_tmpdir(target, sizeof(target), "cleanup_boundary", "target");
        int n = snprintf(sentinel, sizeof(sentinel), "%s/public-sentinel", target);
        ASSERT(n > 0 && (size_t)n < sizeof(sentinel));
        FILE *file = fopen(sentinel, "wb");
        ASSERT(file != NULL);
        bool wrote = fputs("PUBLIC cleanup boundary", file) >= 0;
        int closed = fclose(file);
        ASSERT(wrote);
        ASSERT_EQ(closed, 0);
        n = snprintf(link, sizeof(link), "%s/link", root);
        ASSERT(n > 0 && (size_t)n < sizeof(link));
        char selected[PATH_MAX];
        n = snprintf(selected, sizeof(selected), "%s%s", target,
                     mode == 3 ? "/missing" : "");
        ASSERT(n > 0 && (size_t)n < sizeof(selected));
        if (mode == 3)
            ASSERT_EQ(platform_file_shape_read(selected), PLATFORM_FILE_SHAPE_MISSING);
        ASSERT_EQ(symlink(selected, link), 0);
        if (mode == 0)
            (void)test_rm_rf_recursive(link);
        else if (mode == 1)
            (void)test_rm_rf_recursive(root);
        else if (mode == 2)
            test_cleanup_tmpdir(link);
        else {
            n = snprintf(selected, sizeof(selected), "%s%s", link,
                         mode == 4 ? "/" : "");
            ASSERT(n > 0 && (size_t)n < sizeof(selected));
            (void)test_rm_rf_recursive(selected);
        }
        ASSERT_EQ(access(target, F_OK), 0);
        ASSERT_EQ(access(sentinel, F_OK), 0);
        ASSERT_EQ(platform_file_shape_read(link), PLATFORM_FILE_SHAPE_MISSING);
        PASS();
    } _test_next:;
    /* Every target is this test's sibling directory. Remove the link first,
     * even when an assertion failed, before ordinary fixture retirement. */
    if (link[0]) (void)unlink(link);
    if (root[0]) (void)test_rm_rf_recursive(root);
    if (target[0]) (void)test_rm_rf_recursive(target);
    return failures;
}
#endif

static bool exact_suggestions_valid(const char *out)
{
    size_t count = 0;
    const char *next = out;
    while ((next = strstr(next, "\n  ")) != NULL) {
        next += 3;
        size_t len = strcspn(next, "\n");
        char name[ZCL_TEST_GROUP_FULL_MAX];
        if (len == 0 || len >= sizeof(name)) return false;
        memcpy(name, next, len);
        name[len] = '\0';
        if (!zcl_test_group_catalog_contains(name) || ++count > 3)
            return false;
    }
    return count > 0;
}

static int test_exact_set_diagnostics(void)
{
    int failures = 0;
    TEST("exact set: unknown token explains separator and closest names") {
        char out[4096];
        int rc = capture_command(
            "" TGS_LIST " --resolve-exact-set zvec 2>&1",
            out, sizeof(out));
        ASSERT_EQ(rc, 1);
        ASSERT(strstr(out, "unknown exact group 'zvec'") != NULL);
        ASSERT(strstr(out, "comma-separated") != NULL);
        ASSERT(strstr(out, "closest registered names:") != NULL);
        ASSERT(exact_suggestions_valid(out));
        rc = capture_command(
            "" TGS_LIST " --resolve-exact-set test_dev_landd 2>&1",
            out, sizeof(out));
        ASSERT_EQ(rc, 1);
        ASSERT(strstr(out, "closest registered names:\n  test_dev_land\n") != NULL);
        ASSERT(exact_suggestions_valid(out));
        PASS();
    } _test_next:;
    return failures;
}

static int test_exact_set_mixed(void)
{
    int failures = 0;
    TEST("exact set: every unknown token is named without admitting prefix") {
        char out[4096];
        int rc = capture_command(
            "" TGS_LIST " --resolve-exact-set api,zvec,api_missing 2>&1",
            out, sizeof(out));
        ASSERT_EQ(rc, 1);
        ASSERT(strstr(out, "unknown exact group 'zvec'") != NULL);
        ASSERT(strstr(out, "unknown exact group 'api_missing'") != NULL);
        ASSERT(strstr(out, "unknown exact group 'api'") == NULL);
        rc = capture_command(
            "" TGS_LIST " --resolve-exact-set api,zvec,api_missing 2>/dev/null",
            out, sizeof(out));
        ASSERT_EQ(rc, 1);
        ASSERT(out[0] == '\0');
        rc = capture_command(
            "" TGS_LIST " --resolve-exact-set api,zvec,,api_missing 2>&1",
            out, sizeof(out));
        ASSERT_EQ(rc, 1);
        ASSERT(strstr(out, "empty exact group token") != NULL);
        ASSERT(strstr(out, "unknown exact group 'zvec'") != NULL);
        ASSERT(strstr(out, "unknown exact group 'api_missing'") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_exact_set_empty(void)
{
    int failures = 0;
    TEST("exact set: empty selection explains accepted syntax") {
        char out[4096];
        int rc = capture_command(
            "" TGS_LIST " --resolve-exact-set '' 2>&1",
            out, sizeof(out));
        ASSERT_EQ(rc, 2);
        ASSERT(strstr(out, "empty") != NULL);
        ASSERT(strstr(out, "comma-separated") != NULL);
        rc = capture_command(
            "" TGS_LIST " --resolve-exact-set api,,impact_composition 2>&1",
            out, sizeof(out));
        ASSERT_EQ(rc, 1);
        ASSERT(strstr(out, "empty exact group token") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_exact_set_valid(void)
{
    int failures = 0;
    TEST("exact set: comma sets remain ordered and deduplicated") {
        char out[4096];
        int rc = capture_command(
            "" TGS_LIST " --resolve-exact-set api,impact_composition,api 2>&1",
            out, sizeof(out));
        ASSERT_EQ(rc, 0);
        ASSERT(strcmp(out, "test_api,test_impact_composition\n") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_exact_set_space_separator(void)
{
    int failures = 0;
    TEST("exact set: spaces remain invalid and comma multi-set is explained") {
        char out[4096];
        int rc = capture_command(
            "" TGS_LIST " --resolve-exact-set 'dev_land impact_composition' 2>&1",
            out, sizeof(out));
        ASSERT_EQ(rc, 1);
        ASSERT(strstr(out, "unknown exact group 'dev_land impact_composition'") != NULL);
        ASSERT(strstr(out, "comma-separated") != NULL);
        ASSERT(strstr(out, "ONLY=dev_land,impact_composition") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_registry_exact_resolution(void)
{
    int failures = 0;
    TEST("test group selector: legacy plan id resolves to one canonical id") {
        char out[4096];
        char bounded[64];
        int rc = capture_command("yes x 2>/dev/null | head -c 65536", bounded,
                                 sizeof(bounded));
        ASSERT(rc == 0);
        ASSERT(strlen(bounded) == sizeof(bounded) - 1);

        rc = capture_command(
            "" TGS_LIST " --resolve-exact api 2>&1", out,
            sizeof(out));
        ASSERT(rc == 0);
        ASSERT(strcmp(out, "test_api\n") == 0);

        rc = capture_command(
            "" TGS_LIST " --resolve-exact test_api 2>&1", out,
            sizeof(out));
        ASSERT(rc == 0);
        ASSERT(strcmp(out, "test_api\n") == 0);

        rc = capture_command(
            "" TGS_LIST " --resolve-exact api_missing 2>&1",
            out, sizeof(out));
        ASSERT(rc == 1);
        ASSERT(out[0] == '\0');

        /* Registry membership is whole-name only. A strict prefix or suffix
         * of a registered name (test_api) is not itself registered, so a
         * lookup that degraded into substring or prefix matching fails here. */
        rc = capture_command(
            "" TGS_LIST " --resolve-exact test_ap 2>&1", out,
            sizeof(out));
        ASSERT(rc == 1);
        ASSERT(out[0] == '\0');
        rc = capture_command(
            "" TGS_LIST " --resolve-exact est_api 2>&1", out,
            sizeof(out));
        ASSERT(rc == 1);
        ASSERT(out[0] == '\0');

        /* Two plan tokens that select the same group print it once, in
         * first-selected order. */
        rc = capture_command(
            "" TGS_LIST " --resolve-proof test_api api 2>&1",
            out, sizeof(out));
        ASSERT(rc == 0);
        ASSERT(strncmp(out, "test_api\n", strlen("test_api\n")) == 0);
        ASSERT(strstr(out + 1, "\ntest_api\n") == NULL);
        ASSERT(strstr(out, "test_native_api_contract\n") != NULL);

        rc = capture_command(
            "" TGS_LIST " --check-impact-rules 2>&1", out,
            sizeof(out));
        ASSERT(rc == 0);
        ASSERT(out[0] == '\0');

        char fixture_path[256];
        int fixture_n = snprintf(
            fixture_path, sizeof(fixture_path),
            "test-tmp/impact-rules-negative-%ld.def", (long)getpid());
        ASSERT(fixture_n > 0 && (size_t)fixture_n < sizeof(fixture_path));
        FILE *fixture = fopen(fixture_path, "w");
        ASSERT(fixture != NULL);
        ASSERT(fprintf(fixture,
            "AGENT_IMPACT_RULE(\"tests/harness/src/test_hex_codec.c\", \"\")\n"
            "AGENT_IMPACT_RULE(\"tests/harness/src/test_api.c\", \"api_missing\")\n"
            "AGENT_IMPACT_RULE(\"tests/harness/src/test_hex_codec.c\", \"api\")\n") > 0);
        ASSERT(fclose(fixture) == 0);
        char fixture_command[512];
        int command_n = snprintf(
            fixture_command, sizeof(fixture_command),
            "" TGS_LIST " --check-impact-rules %s 2>&1",
            fixture_path);
        ASSERT(command_n > 0 && (size_t)command_n < sizeof(fixture_command));
        rc = capture_command(fixture_command, out, sizeof(out));
        ASSERT(remove(fixture_path) == 0);
        ASSERT(rc == 1);
        ASSERT(strstr(out, "empty impact proof plan") != NULL);
        ASSERT(strstr(out, "non-exact impact proof id: api_missing") != NULL);
        ASSERT(strstr(out, "omits its registered group test_hex_codec") !=
               NULL);

        rc = capture_command(
            "" TGS_LIST " --resolve-proof make_lint_gates "
            "api 2>&1", out, sizeof(out));
        ASSERT(rc == 0);
        ASSERT(strstr(out, "test_make_lint_gates\n") != NULL);
        ASSERT(strstr(out, "test_make_lint_gates_shard_01\n") != NULL);
        ASSERT(strstr(out, "test_make_lint_gates_heavy_02\n") != NULL);
        ASSERT(strstr(out, "test_make_lint_gates_heavy_03\n") != NULL);
        ASSERT(strstr(out, "test_api\n") != NULL);
        ASSERT(strstr(out, "test_native_api_contract\n") != NULL);

        rc = capture_command(
            "" TGS_LIST " --resolve-proof test_api 2>&1",
            out, sizeof(out));
        ASSERT(rc == 0);
        ASSERT(strcmp(out, "test_api\n") == 0);

        /* Coverage migration is lossless: a legacy family selector becomes
         * exact full IDs, but only after its exact primary is admitted. */
        rc = capture_command(
            "" TGS_LIST " --resolve-proof stage_repair 2>&1",
            out, sizeof(out));
        ASSERT(rc == 0);
        ASSERT(strstr(out, "test_stage_repair\n") != NULL);
        ASSERT(strstr(out, "test_stage_repair_coin_backfill\n") != NULL);
        ASSERT(strstr(out, "test_stage_repair_script_refill\n") != NULL);
        ASSERT(strstr(out, "test_stage_repair_tipfin_backfill\n") != NULL);

        rc = capture_command(
            "" TGS_LIST " --resolve-proof oracle_policy "
            "2>&1", out, sizeof(out));
        ASSERT(rc == 0);
        ASSERT(strstr(out, "test_oracle_policy\n") != NULL);
        ASSERT(strstr(out, "test_groth16_r1cs_oracle\n") != NULL);
        ASSERT(strstr(out, "test_zclassicd_oracle\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* ── declared-family expansion ────────────────────────────────────
 *
 * zcl_test_group_family_expand() is what the proof selector and the plan
 * builder both call. Before it existed the proof resolved an impact-rule
 * token EXACTLY, so `make_lint_gates` -- the token every README/Makefile/docs
 * rule names -- selected the one group whose body is the root-file check and
 * the sandbox cleanup, and none of the shards that actually read those files.
 * A README rewrite landed through such a proof and left main red on
 * test_make_lint_gates_shard_08 and test_make_lint_gates_realroot for six
 * hours. */

#define FAMILY_EXPAND_MAX 64

struct family_expansion {
    char ids[FAMILY_EXPAND_MAX][ZCL_TEST_GROUP_FULL_MAX];
    size_t len;
    bool overflowed;
};

static bool family_expansion_collect(const char *full_id, void *ctx)
{
    struct family_expansion *seen = ctx;
    if (seen->len >= FAMILY_EXPAND_MAX) {
        seen->overflowed = true;
        return false;
    }
    snprintf(seen->ids[seen->len], ZCL_TEST_GROUP_FULL_MAX, "%s", full_id);
    seen->len++;
    return true;
}

static bool family_expansion_has(const struct family_expansion *seen,
                                 const char *full_id)
{
    for (size_t i = 0; i < seen->len; i++)
        if (strcmp(seen->ids[i], full_id) == 0)
            return true;
    return false;
}

static int test_declared_family_expansion(void)
{
    int failures = 0;
    TEST("test group selector: a declared family token reaches every shard") {
        struct family_expansion lint = {0};
        ASSERT(zcl_test_group_family_expand("make_lint_gates",
                                            family_expansion_collect, &lint));
        ASSERT(!lint.overflowed);
        /* The primary comes first: the expansion is a superset of the exact
         * resolution, never a replacement for it. */
        ASSERT(lint.len > 1);
        ASSERT(strcmp(lint.ids[0], "test_make_lint_gates") == 0);
        for (unsigned shard = 1; shard <= 8; shard++) {
            char id[ZCL_TEST_GROUP_FULL_MAX];
            snprintf(id, sizeof(id), "test_make_lint_gates_shard_%02u", shard);
            ASSERT(family_expansion_has(&lint, id));
        }
        ASSERT(family_expansion_has(&lint, "test_make_lint_gates_realroot"));
        ASSERT(family_expansion_has(&lint, "test_make_lint_gates_partition"));
        ASSERT(family_expansion_has(&lint, "test_make_lint_gates_heavy_01"));
        ASSERT(family_expansion_has(&lint, "test_make_lint_gates_heavy_02"));
        ASSERT(family_expansion_has(&lint, "test_make_lint_gates_heavy_03"));
#if defined(__linux__)
        ASSERT(family_expansion_has(&lint, "test_make_lint_gates_heavy_04"));
        ASSERT(zcl_test_group_is_integration_only("test_make_lint_gates_heavy_04"));
#endif
        /* Every member is a registered group, and the shard list is derived
         * from the catalog rather than written down here: a shard added to
         * the registry joins the family with no edit to this test. */
        size_t registered = 0;
        for (size_t i = 0; i < lint.len; i++)
            ASSERT(zcl_test_group_catalog_contains(lint.ids[i]));
        for (size_t i = 0; i < zcl_test_group_catalog_count(); i++)
            if (strncmp(zcl_test_group_catalog_at(i), "test_make_lint_gates",
                        strlen("test_make_lint_gates")) == 0)
                registered++;
        ASSERT(lint.len == registered);

        /* The gateway umbrella: its base group only proves the shard
         * partition, so an impact rule naming `fleet_gateway` must reach
         * every registered test_fleet_gateway* shard or a proof runs none
         * of the gateway sub-suites. */
        struct family_expansion gw = {0};
        ASSERT(zcl_test_group_family_expand("fleet_gateway",
                                            family_expansion_collect, &gw));
        ASSERT(!gw.overflowed);
        ASSERT(gw.len > 1);
        ASSERT(strcmp(gw.ids[0], "test_fleet_gateway") == 0);
        ASSERT(family_expansion_has(&gw, "test_fleet_gateway_shard_01"));
        size_t gw_registered = 0;
        for (size_t i = 0; i < zcl_test_group_catalog_count(); i++)
            if (strncmp(zcl_test_group_catalog_at(i), "test_fleet_gateway",
                        strlen("test_fleet_gateway")) == 0) {
                gw_registered++;
                ASSERT(family_expansion_has(&gw,
                                            zcl_test_group_catalog_at(i)));
            }
        ASSERT(gw.len == gw_registered);

        /* An exact single-group token still yields exactly one group. */
        struct family_expansion exact = {0};
        ASSERT(zcl_test_group_family_expand("test_api",
                                            family_expansion_collect, &exact));
        ASSERT(exact.len == 1);
        ASSERT(strcmp(exact.ids[0], "test_api") == 0);

        /* And a legacy prefixless token with NO declared family expands to
         * its primary alone. This is the guard against a bare substring
         * rule: "api" must not drag in test_native_api_contract merely
         * because the name contains it. */
        struct family_expansion legacy = {0};
        ASSERT(zcl_test_group_family_expand("api", family_expansion_collect,
                                            &legacy));
        ASSERT(legacy.len == 1);
        ASSERT(strcmp(legacy.ids[0], "test_api") == 0);
        ASSERT(!family_expansion_has(&legacy, "test_native_api_contract"));

        /* An unknown token still fails, with and without a visitor, and a
         * NULL visitor is the admission question the plan builder asks. */
        struct family_expansion missing = {0};
        ASSERT(!zcl_test_group_family_expand("api_missing",
                                             family_expansion_collect,
                                             &missing));
        ASSERT(missing.len == 0);
        ASSERT(!zcl_test_group_family_expand("api_missing", NULL, NULL));
        ASSERT(!zcl_test_group_family_expand(NULL, NULL, NULL));
        ASSERT(!zcl_test_group_family_expand("", NULL, NULL));
        ASSERT(zcl_test_group_family_expand("make_lint_gates", NULL, NULL));
        char csv[4096], too_small[4] = "old";
        ASSERT(zcl_test_group_family_csv("make_lint_gates", csv, sizeof(csv)));
        ASSERT(strstr(csv, "test_make_lint_gates_heavy_03") != NULL);
        ASSERT(strncmp(csv, "test_make_lint_gates,", 21) == 0);
        ASSERT(!zcl_test_group_family_csv("make_lint_gates", too_small, sizeof(too_small)));
        ASSERT_EQ(too_small[0], '\0');
        ASSERT(!zcl_test_group_family_csv("api_missing", csv, sizeof(csv)));
        ASSERT_EQ(csv[0], '\0');

        /* A visitor that refuses aborts the walk and the expansion reports
         * failure, so a caller out of room refuses instead of quietly
         * running a narrower set than the plan asked for. */
        struct family_expansion tiny = {0};
        tiny.len = FAMILY_EXPAND_MAX;
        ASSERT(!zcl_test_group_family_expand("make_lint_gates",
                                             family_expansion_collect, &tiny));
        ASSERT(tiny.overflowed);
        tiny.overflowed = false;
        ASSERT(!zcl_test_group_family_expand("api", family_expansion_collect,
                                             &tiny));
        ASSERT(tiny.overflowed);
        ASSERT(zcl_test_group_family_expand("test_api", NULL, NULL));
        PASS();
    } _test_next:;
    return failures;
}

static bool umbrella_all_but_first_shard(const char *full_id, void *ctx)
{
    const char *umbrella = ctx;
    char first[ZCL_TEST_GROUP_FULL_MAX];
    snprintf(first, sizeof(first), "%s_shard_01", umbrella);
    return strcmp(full_id, first) != 0;
}

static bool umbrella_every_shard(const char *full_id, void *ctx)
{
    (void)full_id;
    (void)ctx;
    return true;
}

/* Entries of a NULL-terminated list of named extras; 0 for no list. */
static size_t plan_extra_count(const char *const *extras)
{
    size_t n = 0;
    while (extras && extras[n]) n++;
    return n;
}

static bool plan_extra_named(const char *const *extras, const char *id)
{
    for (size_t i = 0; extras && extras[i]; i++)
        if (strcmp(extras[i], id) == 0) return true;
    return false;
}

/* One umbrella's selection contract, asked through every expansion the
 * proof, the plan builder and the runner use. */
static int umbrella_contract(const char *umbrella, const char *token,
                             const char *const *plan_extras)
{
    int failures = 0;
    TEST("test group selector: an umbrella runs whole only when named "
         "exactly, and as its shards everywhere else") {
        char shard_prefix[ZCL_TEST_GROUP_FULL_MAX];
        size_t shards = zcl_test_group_umbrella_shard_count(umbrella);
        snprintf(shard_prefix, sizeof(shard_prefix), "%s_shard_", umbrella);
        ASSERT(zcl_test_group_is_umbrella(umbrella));
        ASSERT(shards >= 2);
        ASSERT(zcl_test_group_umbrella_subsumed(
            umbrella, umbrella_every_shard, NULL));
        /* Keep the umbrella when a shard is missing. */
        ASSERT(!zcl_test_group_umbrella_subsumed(
            umbrella, umbrella_all_but_first_shard, (void *)umbrella));

        /* The declared family: every shard, never the umbrella. */
        struct family_expansion fam = {0};
        ASSERT(zcl_test_group_family_expand(token, family_expansion_collect,
                                            &fam));
        ASSERT(!fam.overflowed);
        ASSERT(!family_expansion_has(&fam, umbrella));
        ASSERT(fam.len == shards);
        for (size_t i = 0; i < fam.len; i++) {
            ASSERT(strncmp(fam.ids[i], shard_prefix, strlen(shard_prefix)) ==
                   0);
            ASSERT(zcl_test_group_is_umbrella_shard(umbrella, fam.ids[i]));
        }

        /* The exact id is the historic group, whole. */
        struct family_expansion whole = {0};
        ASSERT(zcl_test_group_family_expand(umbrella,
                                            family_expansion_collect,
                                            &whole));
        ASSERT(whole.len == 1);
        ASSERT(strcmp(whole.ids[0], umbrella) == 0);

        /* The plan expansion folds the same way. */
        static char out[FAMILY_EXPAND_MAX][ZCL_TEST_GROUP_FULL_MAX];
        bool truncated = true;
        const char *legacy[] = {token};
        size_t n = zcl_test_group_expand_plan(legacy, 1, out,
                                              FAMILY_EXPAND_MAX, &truncated);
        ASSERT(!truncated);
        ASSERT(n == shards + plan_extra_count(plan_extras));
        size_t extras = 0;
        for (size_t i = 0; i < n; i++) {
            if (plan_extra_named(plan_extras, out[i]))
                extras++;
            else
                ASSERT(zcl_test_group_is_umbrella_shard(umbrella, out[i]));
            for (size_t j = 0; j < i; j++)
                ASSERT(strcmp(out[i], out[j]) != 0);
        }
        ASSERT(extras == plan_extra_count(plan_extras));
        /* Require each shard and each named extra exactly once. */
        const char *exact[] = {umbrella};
        n = zcl_test_group_expand_plan(exact, 1, out, FAMILY_EXPAND_MAX,
                                       &truncated);
        ASSERT(!truncated);
        ASSERT(n == 1);
        ASSERT(strcmp(out[0], umbrella) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_umbrella_groups(void)
{
    int failures = 0;
    TEST("test group selector: umbrella declarations are well formed") {
        ASSERT(zcl_test_group_umbrellas_valid());
        /* An ordinary group, and a sharded group whose base is not an
         * umbrella, are never subsumed. */
        ASSERT(!zcl_test_group_is_umbrella("test_api"));
        ASSERT(!zcl_test_group_is_umbrella("test_fleet_gateway"));
        ASSERT(!zcl_test_group_umbrella_subsumed(
            "test_fleet_gateway", umbrella_every_shard, NULL));
        ASSERT(zcl_test_group_umbrella_shard_count("test_api") == 0);
        PASS();
    } _test_next:;
    /* Legacy plan tokens also retain independent substring matches. */
    static const struct {
        const char *umbrella, *token, *extras[7];
    } contracts[] = {
        {"test_zcode_swarm_net", "zcode_swarm_net", {NULL}},
        {"test_zcode_package_dev", "zcode_package_dev",
         {"test_zcode_package_dev_prepare_budget"}},
        {"test_build_fabric", "build_fabric", {"test_build_fabric_attach"}},
        {"test_fleet_board", "fleet_board",
         {"test_fleet_board_bridge", "test_fleet_board_carriage",
          "test_fleet_board_inbox", "test_fleet_board_thread",
          "test_fleet_board_prefix", "test_fleet_board_replication"}},
        {"test_devagent_worker", "devagent_worker", {"test_devagent_worker_guards"}},
        {"test_dev_land", "dev_land",
         {"test_dev_land_selfupgrade", "test_dev_land_window", "test_dev_land_remote"}},
        {"test_impact_composition", "impact_composition", {NULL}},
        {"test_test_group_selector", "test_group_selector", {NULL}},
    };
    for (size_t i = 0; i < sizeof(contracts) / sizeof(contracts[0]); i++)
        failures += umbrella_contract(contracts[i].umbrella, contracts[i].token,
                                      contracts[i].extras);
    return failures;
}

static bool tgs_selection_output(const char *out, bool exact)
{
    bool umbrella = strstr(out, "SELECTED test_zcode_swarm_net\n") != NULL;
    return umbrella == exact && strstr(out, "executed=0 cache_probes=0") &&
        !strstr(out, "attempt group=") && !strstr(out, "PROBE ") &&
        !strstr(out, "cache PLAN") &&
        (exact ? strstr(out, "SELECTION-ONLY groups=1 ") != NULL :
                 strstr(out, "SELECTED test_zcode_swarm_net_shard_01\n") != NULL);
}

static int test_umbrella_runner_fold(void)
{
    int failures = 0;
    TEST("test group selector: the runner folds an umbrella into its shards "
         "for --only and keeps it whole for --exact") {
        /* Inspect the dispatch selection without opening the verdict cache
         * or running any selected sub-suite. */
        static char out[256 * 1024];
        char exe[PATH_MAX];
        char command[PATH_MAX + 160];
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        int n = snprintf(command, sizeof(command),
                         "'%s' --jobs=1 --only=zcode_swarm_net --no-cache "
                         "--selection-only 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT(capture_command(command, out, sizeof(out)) == 0);
        ASSERT(strstr(out, "test_zcode_swarm_net runs as its") != NULL);
        ASSERT(tgs_selection_output(out, false));
        n = snprintf(command, sizeof(command),
                     "'%s' --jobs=1 --exact=test_zcode_swarm_net --no-cache "
                     "--selection-only 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT(capture_command(command, out, sizeof(out)) == 0);
        ASSERT(strstr(out, "runs as its") == NULL);
        ASSERT(tgs_selection_output(out, true));
        PASS();
    } _test_next:;
    return failures;
}

static int test_dev_land_runner_fold(void)
{
    int failures = 0;
    TEST("dev_land selection: expanded family runs four shards once; "
         "exact historical id stays whole") {
        static char out[256 * 1024];
        char exe[PATH_MAX], command[PATH_MAX + 160];
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        int n = snprintf(command, sizeof(command),
            "'%s' --jobs=1 --only=dev_land --no-cache "
            "--selection-only 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT(capture_command(command, out, sizeof(out)) == 0);
        ASSERT(strstr(out, "SELECTED test_dev_land\n") == NULL);
        for (unsigned s = 1; s <= 8; s++) {
            char line[80];
            snprintf(line, sizeof(line),
                     "SELECTED test_dev_land_shard_%02u\n", s);
            const char *found = strstr(out, line);
            ASSERT(found != NULL);
            ASSERT(strstr(found + strlen(line), line) == NULL);
        }
        /* --only also matches the independent dev_land_window group;
         * shard ownership never absorbs or suppresses that group. */
        ASSERT(strstr(out, "SELECTED test_dev_land_window\n") != NULL);
        ASSERT(strstr(out, "executed=0 cache_probes=0") != NULL);
        n = snprintf(command, sizeof(command),
            "'%s' --jobs=1 --exact=test_dev_land --no-cache "
            "--selection-only 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT(capture_command(command, out, sizeof(out)) == 0);
        ASSERT(strstr(out, "SELECTED test_dev_land\n") != NULL);
        ASSERT(strstr(out, "SELECTED test_dev_land_shard_") == NULL);
        ASSERT(strstr(out, "SELECTED test_dev_land_window\n") == NULL);
        ASSERT(strstr(out, "SELECTION-ONLY groups=1 ") != NULL);
        ASSERT(strstr(out, "executed=0 cache_probes=0") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_selection_only_no_acquisition(void)
{
    int failures = 0;
    TEST("runner: selection-only leaves cache and child state absent") {
        char root[PATH_MAX], exe[PATH_MAX], command[8 * PATH_MAX], out[16384];
        char cache[PATH_MAX + 32], attempts[PATH_MAX + 32];
        test_make_tmpdir(root, sizeof(root), "tgs_selection", "no-acquisition");
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        int n = snprintf(command, sizeof(command),
            "cd '%s' && env ZCL_TEST_CACHE=1 ZCL_TEST_CACHE_DUMP=test_hex_codec "
            "ZCL_TESTCACHE_STORE_ROOT='%s/cache-sentinel' '%s' --verbose --cache "
            "--selection-only --exact=test_hex_codec 2>&1", root, root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        int rc = capture_command(command, out, sizeof(out));
        n = snprintf(cache, sizeof(cache), "%s/cache-sentinel", root);
        ASSERT(n > 0 && (size_t)n < sizeof(cache));
        n = snprintf(attempts, sizeof(attempts), "%s/test-tmp", root);
        ASSERT(n > 0 && (size_t)n < sizeof(attempts));
        bool untouched = access(cache, F_OK) != 0 && access(attempts, F_OK) != 0;
        ASSERT(test_rm_rf_recursive(root) == 0);
        ASSERT_EQ(rc, 0);
        ASSERT(untouched);
        ASSERT(strstr(out, "SELECTED test_hex_codec\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_selection_only_conflicts(void)
{
    int failures = 0;
    TEST("runner: selection-only refuses competing modes and module activation") {
        char exe[PATH_MAX], command[3 * PATH_MAX], out[8192];
        const char *modes[] = {"--list", "--list-build-needs", "--source-id",
                              "--cache-probe-only", "--state-isolation-probe"};
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
            int n = snprintf(command, sizeof(command),
                "'%s' --selection-only --exact=test_hex_codec %s 2>&1", exe, modes[i]);
            ASSERT(n > 0 && (size_t)n < sizeof(command));
            ASSERT_EQ(capture_command(command, out, sizeof(out)), 2);
            ASSERT(strstr(out, "selection-only refuses conflicting") != NULL);
        }
        int n = snprintf(command, sizeof(command),
            "env ZCL_HOTSWAP_TEST_MODULE=/missing-selection-sentinel "
            "'%s' --selection-only --exact=test_hex_codec 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 2);
        ASSERT(strstr(out, "selection-only refuses module activation") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_selection_only_invalid(void)
{
    int failures = 0;
    TEST("runner: selection-only rejects an unknown exact group") {
        char exe[PATH_MAX], command[PATH_MAX + 160], out[8192];
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        int n = snprintf(command, sizeof(command),
            "'%s' --no-cache --selection-only --exact=no_such_selection_group 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 2);
        ASSERT(strstr(out, "SELECTION-ONLY") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_mixed_plan_union(void)
{
    int failures = 0;
    TEST("plan union validates every token before publishing ordered rows") {
        const char *ids[] = {"test_group_selector", "test_api", "api",
                             "test_hex_codec", "test_api"};
        size_t count = sizeof(ids) / sizeof(ids[0]);
        char rows[FAMILY_EXPAND_MAX][ZCL_TEST_GROUP_FULL_MAX];
        bool truncated = true;
        size_t n = zcl_test_group_expand_plan(ids, count, rows, FAMILY_EXPAND_MAX,
                                              &truncated);
        ASSERT(n <= FAMILY_EXPAND_MAX);
        ASSERT(!truncated);
        size_t seen = 0;
        for (size_t i = 0; i < zcl_test_group_catalog_count(); i++) {
            const char *full = zcl_test_group_catalog_at(i);
            if (strcmp(full, "test_test_group_selector") == 0) continue;
            bool member = false;
            for (size_t j = 0; j < count; j++)
                member |= zcl_test_group_plan_selects(ids[j], full);
            if (!member) continue;
            ASSERT(seen < n);
            ASSERT(strcmp(rows[seen], full) == 0);
            seen++;
        }
        ASSERT(n == seen);
        size_t immediate = zcl_test_group_expand_plan_immediate(
            ids, count, rows, FAMILY_EXPAND_MAX, &truncated);
        ASSERT(!truncated);
        ASSERT(immediate < n);
        ASSERT(immediate > 0);
        for (size_t i = 0; i < immediate; i++)
            ASSERT(!zcl_test_group_is_integration_only(rows[i]));
        const char *invalid[] = {"test_hex_codec", "no_such_proof_group"};
        memcpy(rows[0], "untouched", sizeof("untouched"));
        truncated = true;
        ASSERT(zcl_test_group_expand_plan(invalid, 2, rows, 1, &truncated)
               == SIZE_MAX);
        ASSERT(!truncated);
        ASSERT(strcmp(rows[0], "untouched") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_native_catalog_resolution(void)
{
    int failures = 0;
    TEST("test group selector: C catalog owns exact proof expansion") {
        ASSERT(zcl_test_group_catalog_count() > 800);
        ASSERT(zcl_test_group_catalog_contains("test_api"));
        ASSERT(zcl_test_group_integration_policy_valid());
        ASSERT(!zcl_test_group_catalog_contains("api"));
        ASSERT(zcl_test_group_source_is_semantic_leaf(
            "tests/harness/src/test_stage_repair_coin_backfill.c"));
        ASSERT(!zcl_test_group_source_is_semantic_leaf(
            "tests/harness/src/test_dev_platform.c"));
        /* wallet_create is a base group plus four shards: not a leaf, and
         * its token reaches every shard. */
        ASSERT(!zcl_test_group_source_is_semantic_leaf(
            "tests/harness/src/test_wallet_create.c"));
        ASSERT(zcl_test_group_plan_selects("wallet_create",
                                           "test_wallet_create_shard_01"));
        ASSERT(zcl_test_group_plan_selects("wallet_create",
                                           "test_wallet_create_shard_04"));
        ASSERT(zcl_test_group_source_is_semantic_leaf(
            "tests/harness/src/test_file_controller.c"));
        ASSERT(zcl_test_group_source_is_semantic_leaf(
            "tests/harness/src/test_cold_join_sovereign.c"));
        ASSERT(!zcl_test_group_source_is_semantic_leaf(
            "tests/harness/src/test_test_group_selector.c"));
        ASSERT(!zcl_test_group_source_is_semantic_leaf(
            "tests/harness/src/test_api.c"));

        char full[ZCL_TEST_GROUP_FULL_MAX];
        ASSERT(zcl_test_group_resolve_exact("api", full));
        ASSERT(strcmp(full, "test_api") == 0);
        ASSERT(zcl_test_group_resolve_exact("test_api", full));
        ASSERT(strcmp(full, "test_api") == 0);
        ASSERT(!zcl_test_group_resolve_exact("api_missing", full));
        /* The indexed catalog must answer exactly like a linear scan: for
         * every row, its bare name, and a missing sibling, count the rows a
         * resolve can name and require the same verdict and the same row. */
        for (size_t row = 0; row < zcl_test_group_catalog_count(); row++) {
            const char *cat = zcl_test_group_catalog_at(row);
            ASSERT(zcl_test_group_catalog_contains(cat));
            const char *bare = strchr(cat, '_') ? strchr(cat, '_') + 1 : cat;
            char missing[ZCL_TEST_GROUP_FULL_MAX + 8];
            snprintf(missing, sizeof(missing), "%s_zz", cat);
            ASSERT(!zcl_test_group_catalog_contains(missing));
            const char *probes[] = { cat, bare, missing };
            for (size_t p = 0; p < 3; p++) {
                char want_t[ZCL_TEST_GROUP_FULL_MAX + 8];
                char want_s[ZCL_TEST_GROUP_FULL_MAX + 8];
                snprintf(want_t, sizeof(want_t), "test_%s", probes[p]);
                snprintf(want_s, sizeof(want_s), "spec_%s", probes[p]);
                size_t hits = 0;
                const char *hit = NULL;
                for (size_t i = 0; i < zcl_test_group_catalog_count(); i++) {
                    const char *c = zcl_test_group_catalog_at(i);
                    if (strcmp(c, probes[p]) == 0 || strcmp(c, want_t) == 0 ||
                        strcmp(c, want_s) == 0) {
                        hit = c;
                        hits++;
                    }
                }
                char got[ZCL_TEST_GROUP_FULL_MAX];
                bool ok = zcl_test_group_resolve_exact(probes[p], got);
                ASSERT(ok == (hits == 1));
                if (ok)
                    ASSERT(strcmp(got, hit) == 0);
            }
        }
        ASSERT(zcl_test_group_plan_selects("test_api", "test_api"));
        ASSERT(!zcl_test_group_plan_selects("test_api",
                                            "test_native_api_contract"));
        ASSERT(zcl_test_group_plan_selects("api",
                                           "test_native_api_contract"));
        ASSERT(zcl_test_group_plan_selects("test_group_selector",
                                           "test_test_group_selector"));

        const char *ids[] = { "api", "stage_repair", "oracle_policy" };
        char expanded[16][ZCL_TEST_GROUP_FULL_MAX];
        bool truncated = true;
        size_t total = zcl_test_group_expand_plan(
            ids, sizeof(ids) / sizeof(ids[0]), expanded,
            sizeof(expanded) / sizeof(expanded[0]), &truncated);
        ASSERT(total == 10);
        ASSERT(!truncated);
        bool saw_api = false, saw_native_api = false, saw_stage_coin = false;
        bool saw_groth = false, saw_zclassicd = false, saw_quorum = false;
        for (size_t i = 0; i < total; i++) {
            saw_api |= strcmp(expanded[i], "test_api") == 0;
            saw_native_api |= strcmp(expanded[i],
                                     "test_native_api_contract") == 0;
            saw_stage_coin |= strcmp(expanded[i],
                                      "test_stage_repair_coin_backfill") == 0;
            saw_groth |= strcmp(expanded[i],
                                "test_groth16_r1cs_oracle") == 0;
            saw_zclassicd |= strcmp(expanded[i],
                                    "test_zclassicd_oracle") == 0;
            saw_quorum |= strcmp(expanded[i], "test_quorum_oracle") == 0;
        }
        ASSERT(saw_api && saw_native_api && saw_stage_coin);
        ASSERT(saw_groth && saw_zclassicd && saw_quorum);

        const char *exact_ids[] = { "test_api" };
        truncated = true;
        ASSERT(zcl_test_group_expand_plan(
                   exact_ids, 1, expanded,
                   sizeof(expanded) / sizeof(expanded[0]), &truncated) == 1);
        ASSERT(!truncated);
        ASSERT(strcmp(expanded[0], "test_api") == 0);

        char one[1][ZCL_TEST_GROUP_FULL_MAX];
        truncated = false;
        ASSERT(zcl_test_group_expand_plan(ids, 3, one, 1, &truncated) == 10);
        ASSERT(truncated);
        const char *invalid[] = { "api_missing" };
        ASSERT(zcl_test_group_expand_plan(invalid, 1, one, 1, &truncated) ==
               SIZE_MAX);

        const char *lint_ids[] = { "make_lint_gates" };
        char immediate[32][ZCL_TEST_GROUP_FULL_MAX];
        truncated = true;
        size_t immediate_total = zcl_test_group_expand_plan_immediate(
            lint_ids, 1, immediate,
            sizeof(immediate) / sizeof(immediate[0]), &truncated);
        ASSERT(immediate_total == 0);
        ASSERT(!truncated);
        ASSERT(zcl_test_group_is_integration_only(
            "test_make_lint_gates_heavy_01"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_make_lint_gates_heavy_02"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_make_lint_gates_heavy_03"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_make_lint_gates_shard_01"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_shielded_payment_gate"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_event_log_kill9"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_event_log_benchmark"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_kill9_recovery"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_chain_advance_atomicity"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_reducer_block_ingest_gate"));
        ASSERT(zcl_test_group_is_integration_only("test_store_e2e_gate"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_store_e2e_shielded"));
        ASSERT(zcl_test_group_is_integration_only(
            "test_self_folded_anchor_heavy"));
        ASSERT(!zcl_test_group_is_integration_only("test_event_log"));
        ASSERT(zcl_test_group_proof_contracts_valid());
        ASSERT(zcl_test_group_proof_contract(
                   "test_shielded_payment_gate") == ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_shielded_receive_persist") == ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_shielded_receive_slice") == ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_shielded_spend_slice") == ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_kill9_recovery") == ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_chain_advance_atomicity") == ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_reducer_block_ingest_gate") == ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_reducer_forward_progress_gate") ==
               ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_parity_slice") == ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_store_e2e_gate") == ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_store_e2e_shielded") == ZCL_TEST_PROOF_STRESS);
        ASSERT(zcl_test_group_proof_contract(
                   "test_event_log_kill9") == ZCL_TEST_PROOF_EVENT_LOG_KILL9);
        ASSERT(zcl_test_group_proof_contract(
                   "test_event_log_benchmark") ==
               ZCL_TEST_PROOF_EVENT_LOG_BENCH);
        ASSERT(zcl_test_group_proof_contract(
                   "test_golden_dev_cycle") ==
               ZCL_TEST_PROOF_GOLDEN_TIMING);
        ASSERT(zcl_test_group_proof_contract("test_event_log") ==
               ZCL_TEST_PROOF_NONE);
        ASSERT(zcl_test_group_catalog_contains(
            "test_zcode_score_receipt_packages"));
        ASSERT(zcl_test_group_catalog_contains(
            "test_zcode_score_receipt_rejections"));
        ASSERT(zcl_test_group_catalog_contains(
            "test_zcode_score_receipt_creation"));
        ASSERT(zcl_test_group_catalog_contains(
            "test_zcode_score_receipt_patronage"));
        ASSERT(zcl_test_group_catalog_contains(
            "test_zcode_score_receipt_reproduction"));
        ASSERT(zcl_test_group_catalog_contains(
            "test_zcode_score_receipt_shadow"));
        for (size_t i = 0; i < immediate_total; i++) {
            ASSERT(strcmp(immediate[i],
                          "test_make_lint_gates_heavy_01") != 0);
            ASSERT(strcmp(immediate[i],
                          "test_make_lint_gates_heavy_02") != 0);
            ASSERT(strcmp(immediate[i],
                          "test_make_lint_gates_heavy_03") != 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_process_sensitive_groups_are_catalog_exclusive(void)
{
    int failures = 0;
    TEST("process-sensitive groups are isolated without serializing catalog structure") {
        ASSERT(zcl_test_group_catalog_contains(
            "test_command_registry_latency"));
        ASSERT(zcl_test_group_requires_exclusive_run(
            "test_command_registry_latency"));
        /* Constant-time comparisons are paired per-thread CPU measurements,
         * so descheduling drops out. They run in the pool (0 of 12 failed
         * beside 56 busy loops); a saturation false delta would still be
         * rerun alone once by the runner. */
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_sapling_crypto"));
        /* ZVCS hard-gates warm status and manifest latency. Running it in
         * the worker pool made unrelated CPU and filesystem producers turn
         * the 20 ms contract into a scheduler-contention measurement. */
        ASSERT(zcl_test_group_requires_exclusive_run(
            "test_vcs_core"));
        /* Exact push proof enables this group's wall-clock assertions, so it
         * must finish before the worker pool can add scheduler contention. */
        ASSERT(zcl_test_group_requires_exclusive_run(
            "test_golden_dev_cycle"));
        /* SIGKILL recovery carries bounded wall-clock budgets and kill
         * windows; execute it before unrelated workers can distort either. */
        ASSERT(zcl_test_group_requires_exclusive_run(
            "test_kill9_recovery"));
        /* Sandbox lint shards retain a bounded parallel lane of their own;
         * they are not smuggled into this serial predicate. */
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_make_lint_gates_shard_01"));
        ASSERT(lint_gates_group_requires_quiet_pool(
            "test_make_lint_gates_shard_01"));
        ASSERT(lint_gates_group_requires_quiet_pool(
            "test_make_lint_gates_shard_08"));
        ASSERT(!lint_gates_group_requires_quiet_pool(
            "test_make_lint_gates_realroot"));
        /* Forced-pool and serial routing are costed in process CPU, not
         * wall time, so a different producer population cannot skew one
         * arm. */
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_validate_parallel_determinism"));
        /* The clean-vs-injected detector keeps the minimum of several reps
         * per point and compares same-window arms; its absolute budgets are
         * not asserted in suite, so it runs in the pool. */
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_simnet_perf"));
        /* The replay-canary fixture waits for the child's run-start stamp,
         * never a poll count, so a loaded host only slows it. */
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_replay_canary_verdict"));
        /* The dev_platform watch-session shards hold process-stop budgets. */
        ASSERT(zcl_test_group_requires_exclusive_run(
            "test_dev_platform_shard_02"));
        ASSERT(zcl_test_group_requires_exclusive_run(
            "test_dev_platform_shard_03"));
        ASSERT(!zcl_test_group_requires_exclusive_run("test_research_freeze_node"));
        ASSERT(zcl_test_group_requires_exclusive_run("test_ironwood_node_e2e"));
        /* Live codeindex witness reconciles build/ depfiles fail-closed, so it
         * must finish before ZCL_TEST_EXCLUSIVE_PASS_DONE releases step=lint. */
        ASSERT(zcl_test_group_requires_exclusive_run(
            "test_impact_composition"));
        ASSERT(zcl_test_group_requires_exclusive_run(
            "test_impact_composition_shard_01"));
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_impact_composition_shard_02"));
        /* Shard 05 validates compiler identity against its shared runner
         * test-tmp path; other pooled fixtures otherwise churn an ancestor. */
        ASSERT(zcl_test_group_requires_exclusive_run(
            "test_dev_platform_shard_05"));
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_dev_platform_shard_04"));
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_dev_platform_shard_06"));
        /* No timing assertion: these run in the pool, with the runner's
         * one-shot alone rerun as the load safety net. */
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_crypto_registry"));
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_devagent_ticketkey"));
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_character_sheet"));
        /* The code-index scale gate budgets CPU (warm query, cold-build
         * linearity), so it runs in the pool. */
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_codeindex_scale"));
        /* This group launches the current runner recursively to prove exact
         * selection. Each nested runner writes its timing report to a private
         * ZCL_TEST_TIMING_DIR, so no concurrent runner can overwrite the file
         * between its write and this test's read; it runs in the pool. */
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_test_group_selector"));
        ASSERT(!zcl_test_group_requires_exclusive_run(
            "test_command_registry_catalog"));
        ASSERT(!zcl_test_group_plan_selects(
            "command_registry_catalog", "test_command_registry_latency"));
        ASSERT(zcl_test_group_plan_selects(
            "command_registry_latency", "test_command_registry_latency"));
        PASS();
    } _test_next:;
    return failures;
}

/* Hosted-CI diagnosis: an rc assert failing deep into this test used to
 * leave no evidence (the captured command output never made the group log).
 * Print the command tag, both rc values, and a bounded output prefix. */
static void dump_bad_rc(const char *tag, int rc, int expected,
                        const char *out)
{
    if (rc == expected) return;
    fprintf(stderr, "%s: rc=%d (expected %d), captured output prefix:\n",
            tag, rc, expected);
    fprintf(stderr, "%.4000s\n", out ? out : "(null)");
}

static bool selector_output_contains(const char *out, const char *expected)
{
    if (out && strstr(out, expected)) return true;
    fprintf(stderr, "selector: missing output '%s', captured prefix:\n%.4000s\n",
            expected, out ? out : "(null)");
    return false;
}

static int tgs_remove_snapshot(const char *root)
{
    if (!root[0] || test_rm_rf_recursive(root) == 0) return 0;
    fprintf(stderr, "selector: failed to remove snapshot %s\n", root);
    return 1;
}

/* The cache probes need the same immutable compiler inputs. Let the
 * first selected case create a private source tree and let the runner check
 * its own derived index on every open. Each case starts a new verdict store.
 * Never keep either directory across selector invocations. */
static bool tgs_open_cache_probe(char source[PATH_MAX], char store[PATH_MAX],
                                 const char *name)
{
    test_make_tmpdir(store, PATH_MAX, name, "cache");
    if (!store[0] || strpbrk(store, "'\"\r\n")) return false;
    if (source[0]) return true;
    test_make_tmpdir(source, PATH_MAX, "tgs_runner", "source");
    return test_nested_runner_inventory(source);
}

static int tgs_close_cache_probe(char source[PATH_MAX], const char *store,
                                 int failures)
{
    failures += tgs_remove_snapshot(store);
    if (failures) {
        failures += tgs_remove_snapshot(source);
        source[0] = '\0';
    }
    return failures;
}

/* A diagnostic --case selects this outer test. Its private child must run
 * its own full group, without applying the parent's case name to it. */
#define TGS_PROBE_ENV "env -u ZCL_TEST_CASE "

/* Landing proofs start the runner with --no-cache so that no environment can
 * re-enable verdict reuse (tools/dev/dev_proof.c, dp_test_dimension_argv).
 * Control: ZCL_TEST_CACHE=1 alone turns the cache on, which prints its PLAN
 * before dispatch. With --no-cache on the command line the same environment
 * must leave every cache path unexecuted and the group must run. */
static int test_runner_no_cache_outranks_env(char source[PATH_MAX])
{
    int failures = 0;
    char root[PATH_MAX] = {0};
    TEST("test group selector: --no-cache outranks ZCL_TEST_CACHE=1") {
        static char out[1024 * 1024];
        char exe[PATH_MAX];
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        ASSERT(exe[0] != '\0');
        ASSERT(tgs_open_cache_probe(source, root, "tgs_env"));
        char command[3 * PATH_MAX + 320];
        int n = snprintf(command, sizeof(command),
                         TGS_PROBE_ENV "ZCL_TEST_CACHE=1 ZCL_TESTCACHE_STORE_ROOT='%s' "
                         "ZCL_DEV_SOURCE_ROOT='%s' '%s' --jobs=1 "
                         "--exact=test_hex_codec 2>&1", root, source, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        int rc = capture_command(command, out, sizeof(out));
        dump_bad_rc("nested env cache control", rc, 0, out);
        ASSERT(rc == 0);
        ASSERT(strstr(out, "cache PLAN") != NULL);
        n = snprintf(command, sizeof(command),
                     TGS_PROBE_ENV "ZCL_TEST_CACHE=1 ZCL_TESTCACHE_STORE_ROOT='%s' "
                     "ZCL_DEV_SOURCE_ROOT='%s' '%s' --jobs=1 "
                     "--exact=test_hex_codec --no-cache 2>&1", root, source, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        rc = capture_command(command, out, sizeof(out));
        dump_bad_rc("nested --no-cache over ZCL_TEST_CACHE=1", rc, 0, out);
        ASSERT(rc == 0);
        ASSERT(strstr(out, "cache PLAN") == NULL);
        ASSERT(strstr(out, "cache probe failed") == NULL);
        ASSERT(strstr(out, "SUITE VERDICT mode=cold") != NULL);
        ASSERT(strstr(out, "groups_ran=1 groups_cached=0") != NULL);
        PASS();
    } _test_next:;
    return tgs_close_cache_probe(source, root, failures);
}

/* Buffers and inputs shared by the nested-runner probes below. The buffers
 * are owned by test_runner_exact_selection, which outlives every probe. */
struct tgs_runner_probe {
    const char *exe;
    const char *true_bin;
    char *command;
    size_t command_cap;
    char *out;
    size_t out_cap;
    char *head;
    size_t head_cap;
    char *tail;
    size_t tail_cap;
};

/* Each probe below returns its failure count and is checked by the caller
 * with ASSERT(probe(...) == 0), so the first failing check still stops the
 * whole TEST exactly where it used to. */
static int tgs_runner_positive_control(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap,
                     TGS_PROBE_ENV "'%s' --jobs=1 --exact=test_hex_codec "
                     "--no-cache 2>&1", p->exe);
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command(p->command, p->out, p->out_cap);
    if (rc != 0)
        fprintf(stderr, "nested exact positive control:\n%s\n", p->out);
    ASSERT(rc == 0);
    ASSERT(strstr(p->out, "groups_ran=1") != NULL);
    ASSERT(strstr(p->out, "groups_failed=0") != NULL);
    ASSERT(strstr(p->out, "\"schema\":\"zcl.test_phase_receipt.v1\"") !=
           NULL);
    ASSERT(strstr(p->out, "\"startup_ms\":") != NULL);
    ASSERT(strstr(p->out, "\"test_body_ms\":") != NULL);
    _test_next:;
    return failures;
}

static int tgs_runner_positive_timing(void)
{
    int failures = 0;
    struct json_value timing = {0};
    ASSERT(selector_timing_read(&timing));
    ASSERT(selector_timing_zero(&timing, "self_skips"));
    ASSERT(selector_timing_zero(&timing, "env_unobserved"));
    ASSERT(selector_timing_zero(&timing, "load_flaky"));
    ASSERT(selector_timing_hex_key(json_get(&timing, "toolkey_full")));
    const struct json_value *module = json_get(&timing,
                                               "hotswap_module_active");
    ASSERT(module && module->type == JSON_BOOL && !json_get_bool(module));
    ASSERT(json_get(&timing, "hotswap_module_sha256") &&
           json_is_null(json_get(&timing, "hotswap_module_sha256")));
    ASSERT(json_get(&timing, "hotswap_module_source") &&
           json_is_null(json_get(&timing, "hotswap_module_source")));
    const struct json_value *timing_rows = json_get(&timing, "groups");
    ASSERT(timing_rows && timing_rows->type == JSON_ARR &&
           json_size(timing_rows) == 1);
    const struct json_value *timing_row = json_at(timing_rows, 0);
    ASSERT(strcmp(json_get_str(json_get(timing_row, "name")),
                  "test_hex_codec") == 0);
    ASSERT(json_get_bool(json_get(timing_row, "measured")));
    ASSERT(json_get_bool(json_get(timing_row, "timing_valid")));
    const struct json_value *elapsed = json_get(timing_row, "ms");
    ASSERT(elapsed && elapsed->type == JSON_INT && json_get_int(elapsed) >= 0);

    const struct json_value *key_valid = json_get(timing_row, "key_valid");
    ASSERT(key_valid && key_valid->type == JSON_BOOL &&
           !json_get_bool(key_valid));
    ASSERT(json_get(timing_row, "input_key") &&
           json_is_null(json_get(timing_row, "input_key")));
    ASSERT(selector_timing_zero(timing_row, "proof_contract"));
    ASSERT(selector_timing_zero(timing_row, "skip_markers"));
    ASSERT(selector_timing_zero(timing_row, "env_unobserved"));
    ASSERT(selector_timing_zero(timing_row, "load_flaky"));
    json_free(&timing);
    _test_next:;
    return failures;
}

static int tgs_runner_source_id(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap, TGS_PROBE_ENV "'%s' --source-id 2>&1",
                     p->exe);
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command(p->command, p->out, p->out_cap);
    dump_bad_rc("nested --source-id", rc, 0, p->out);
    ASSERT(rc == 0);
    char expected_source[80];
    ASSERT(snprintf(expected_source, sizeof(expected_source), "%s\n",
                    zcl_build_source_id_sha256()) == 65);
    ASSERT(strcmp(p->out, expected_source) == 0);
    _test_next:;
    return failures;
}

static int tgs_runner_source_record(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap,
                     TGS_PROBE_ENV "'%s' --source-record 2>&1", p->exe);
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command(p->command, p->out, p->out_cap);
    dump_bad_rc("nested --source-record", rc, 0, p->out);
    ASSERT(rc == 0);
    char expected_record[160];
    ASSERT(snprintf(expected_record, sizeof(expected_record),
                    "%s 1 %s\n", zcl_build_source_id_sha256(),
                    zcl_build_source_mutation_sha256()) == 132);
    ASSERT(strcmp(p->out, expected_record) == 0);
    _test_next:;
    return failures;
}

static int tgs_runner_source_list(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap,
                     TGS_PROBE_ENV "'%s' --source-id --list 2>&1", p->exe);
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command(p->command, p->out, p->out_cap);
    ASSERT(rc == 2);
    ASSERT(strstr(p->out, "Usage:") != NULL);
    _test_next:;
    return failures;
}

static int tgs_runner_two_ids(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap,
                     TGS_PROBE_ENV "'%s' --jobs=1 "
                     "--exact=test_hex_codec,test_byte_order_codec "
                     "--no-cache 2>&1", p->exe);
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command(p->command, p->out, p->out_cap);
    dump_bad_rc("nested exact two-id", rc, 0, p->out);
    ASSERT(rc == 0);
    ASSERT(strstr(p->out, "groups_ran=2") != NULL);
    ASSERT(strstr(p->out, "groups_failed=0") != NULL);
    _test_next:;
    return failures;
}

/* One activation run of the stress group: the proof contract must be active,
 * the cache must be cold, and the input key must match the first run's. */
static int tgs_runner_proof_run(const struct tgs_runner_probe *p, int proof_run,
                                char *first_proof_key, size_t first_cap)
{
    int failures = 0;
    struct json_value timing = {0};
    int rc = capture_command(p->command, p->out, p->out_cap);
    dump_bad_rc("nested proof-contract activation", rc, 0, p->out);
    ASSERT(rc == 0);
    ASSERT(strstr(p->out,
                  "proof contract "
                  "group=test_reducer_block_ingest_gate "
                  "env=ZCL_STRESS_TESTS") != NULL);
    ASSERT(strstr(p->out, "reducer_block_ingest_gate: block 1 is finalized by tip_finalize (reducer, not legacy)... OK") != NULL);
    ASSERT(strstr(p->out, "=== reducer block-ingest gate: 0 failure(s) ===") != NULL);
    ASSERT(selector_output_contains(p->out, "active-proof-contract"));
    ASSERT(strstr(p->out, "cache PLAN — 0 cacheable, 0 cache HIT") !=
           NULL);
    ASSERT(strstr(p->out, "groups_ran=1 groups_cached=0") != NULL);
    ASSERT(strstr(p->out, "groups_failed=0 self_skips=0") != NULL);
    ASSERT(selector_timing_read(&timing));
    const struct json_value *timing_rows = json_get(&timing, "groups");
    ASSERT(timing_rows && json_size(timing_rows) == 1);
    const struct json_value *timing_row = json_at(timing_rows, 0);
    ASSERT(json_get_bool(json_get(timing_row, "measured")));
    ASSERT(!json_get_bool(json_get(timing_row, "cached")));
    ASSERT(json_get_int(json_get(timing_row, "proof_contract")) ==
           ZCL_TEST_PROOF_STRESS);
    ASSERT(json_get_bool(json_get(timing_row, "key_valid")));
    ASSERT(selector_timing_hex_key(json_get(timing_row, "input_key")));
    const char *key = json_get_str(json_get(timing_row, "input_key"));
    if (proof_run == 0)
        memcpy(first_proof_key, key, first_cap);
    else
        ASSERT(strcmp(first_proof_key, key) == 0);
    ASSERT(selector_timing_zero(timing_row, "skip_markers"));
    ASSERT(selector_timing_zero(timing_row, "env_unobserved"));
    json_free(&timing);
    _test_next:;
    return failures;
}

static int tgs_runner_proof_contract(const struct tgs_runner_probe *p,
                                     char source[PATH_MAX])
{
    int failures = 0;
    char first_proof_key[65] = {0};
    char root[PATH_MAX] = {0};
    ASSERT(tgs_open_cache_probe(source, root, "tgs_proof"));
    ASSERT(zcl_test_group_proof_contract("test_reducer_block_ingest_gate") ==
           ZCL_TEST_PROOF_STRESS);
    int n = snprintf(p->command, p->command_cap,
                     TGS_PROBE_ENV "ZCL_TESTCACHE_STORE_ROOT='%s' ZCL_DEV_SOURCE_ROOT='%s' "
                     "'%s' --jobs=1 "
                     "--exact=test_reducer_block_ingest_gate "
                     "--activate-proof-contracts --cache 2>&1", root, source, p->exe);
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    for (int proof_run = 0; proof_run < 2; proof_run++)
        ASSERT(tgs_runner_proof_run(p, proof_run, first_proof_key,
                                    sizeof(first_proof_key)) == 0);
    _test_next:;
    return tgs_close_cache_probe(source, root, failures);
}

static int tgs_runner_stress_env_unset(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap,
                     TGS_PROBE_ENV "-u ZCL_STRESS_TESTS '%s' --jobs=1 "
                     "--exact=test_reducer_block_ingest_gate --no-cache 2>&1", p->exe);
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command(p->command, p->out, p->out_cap);
    ASSERT(rc == 0);
    ASSERT(strstr(p->out, "self_skips=1") != NULL);
    struct json_value timing = {0};
    ASSERT(selector_timing_read(&timing));
    ASSERT(json_get_int(json_get(&timing, "self_skips")) == 1);
    const struct json_value *timing_row =
        json_at(json_get(&timing, "groups"), 0);
    ASSERT(json_get_int(json_get(timing_row, "skip_markers")) > 0);
    ASSERT(json_get_bool(json_get(timing_row, "measured")));
    ASSERT(selector_timing_zero(timing_row, "rc"));
    ASSERT(selector_timing_zero(timing_row, "proof_contract"));
    json_free(&timing);
    _test_next:;
    return failures;
}

static int tgs_runner_activate_requires_exact(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap,
                     TGS_PROBE_ENV "'%s' --activate-proof-contracts --no-cache 2>&1",
                     p->exe);
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command(p->command, p->out, p->out_cap);
    ASSERT(rc == 2);
    ASSERT(strstr(p->out,
                  "--activate-proof-contracts requires an exact selector")
           != NULL);
    _test_next:;
    return failures;
}

static int tgs_runner_exact_refusals(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap,
                     TGS_PROBE_ENV "'%s' --jobs=1 --exact=api --no-cache 2>&1", p->exe);
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command(p->command, p->out, p->out_cap);
    ASSERT(rc == 2);
    ASSERT(strstr(p->out, "--exact contains no registered group: api") !=
           NULL);
    n = snprintf(p->command, p->command_cap,
                 TGS_PROBE_ENV "'%s' --jobs=1 "
                 "--exact=test_hex_codec,api --no-cache 2>&1", p->exe);
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    rc = capture_command(p->command, p->out, p->out_cap);
    ASSERT(rc == 2);
    ASSERT(strstr(p->out, "--exact contains no registered group: api") !=
           NULL);
    _test_next:;
    return failures;
}

static int tgs_runner_make_api(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap,
                     "make -n t-fast-exact ONLY=api "
                     "TEST_PARALLEL_ARGS= "
                     "TEST_PARALLEL_FAST_CANDIDATE=%s "
                     "TEST_PARALLEL_FAST_ACTIVE=%s "
                     "BUILD_SOURCE_RECORD='%s 1 %s' 2>&1",
                     p->true_bin, p->true_bin, zcl_build_source_id_sha256(),
                     zcl_build_source_mutation_sha256());
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command_ends(p->command, p->head, p->head_cap, p->tail,
                                  p->tail_cap);
    dump_bad_rc("make -n t-fast-exact ONLY=api (head)", rc, 0, p->head);
    dump_bad_rc("make -n t-fast-exact ONLY=api (tail)", rc, 0, p->tail);
    ASSERT(rc == 0);
    ASSERT(strstr(p->head, "resolves to exact set test_api") != NULL);
    ASSERT(strstr(p->tail, "--exact=test_api") != NULL);
    _test_next:;
    return failures;
}

static int tgs_runner_make_api_missing(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap,
                     "make -n t-fast-exact ONLY=api_missing "
                     "TEST_PARALLEL_ARGS= "
                     "TEST_PARALLEL_FAST_CANDIDATE=%s "
                     "TEST_PARALLEL_FAST_ACTIVE=%s "
                     "BUILD_SOURCE_RECORD='%s 1 %s' 2>&1",
                     p->true_bin, p->true_bin, zcl_build_source_id_sha256(),
                     zcl_build_source_mutation_sha256());
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command_ends(p->command, p->head, p->head_cap, p->tail,
                                  p->tail_cap);
    ASSERT(rc == 2);
    ASSERT(strstr(p->head, "ONLY='api_missing' is not a valid exact registered group set") != NULL);
    _test_next:;
    return failures;
}

/* A comma list reaching the substring selector is refused at parse time,
 * before any build, and the refusal names the exact-set goal. */
static int tgs_runner_make_comma_list(const struct tgs_runner_probe *p)
{
    int failures = 0;
    int n = snprintf(p->command, p->command_cap,
                     "make -n t-fast ONLY=api,zvec "
                     "TEST_PARALLEL_ARGS= "
                     "TEST_PARALLEL_FAST_CANDIDATE=%s "
                     "TEST_PARALLEL_FAST_ACTIVE=%s "
                     "BUILD_SOURCE_RECORD='%s 1 %s' 2>&1",
                     p->true_bin, p->true_bin, zcl_build_source_id_sha256(),
                     zcl_build_source_mutation_sha256());
    ASSERT(n > 0 && (size_t)n < p->command_cap);
    int rc = capture_command_ends(p->command, p->head, p->head_cap, p->tail,
                                  p->tail_cap);
    ASSERT(rc == 2);
    ASSERT(strstr(p->head, "ONLY=api,zvec is a list; use make t-fast-exact ONLY=api,zvec or one substring") != NULL);
    _test_next:;
    return failures;
}

static int test_runner_exact_selection(char source[PATH_MAX])
{
    int failures = 0;
    TEST("test group selector: runner exact mode executes exactly one id") {
        const char *true_bin = tgs_fixture_executable("/usr/bin/true", "/bin/true");
        ASSERT(true_bin != NULL);
        /* The make -n dry run below prints the full out-of-date recipe
         * chain, and that chain's SIZE is a property of the CHECKOUT's build
         * state, not of the seam under test: invoked from a parent make that
         * just built this profile's epoch chain (isolated t-fast) it is a
         * few KB, but invoked cold — the parallel suite, which builds a
         * different profile, or a fresh clone — every object, session, link
         * and stamp recipe in the chain prints. Measured 12.2 MB on a cold
         * clone of this commit, and it grows with the tree.
         *
         * This probe needs exactly two facts, and they sit at the two ends:
         * the parse-time admission line is the FIRST line, and the selector
         * actually handed to the runner is in the LAST. So capture a bounded
         * head and a bounded tail and throw the middle away — a whole-output
         * buffer is a race against the source tree that the tree wins. An
         * earlier revision sized that buffer at 8 MiB against a claimed
         * ~2 MB worst case; the cold measurement above is 1.5x past it, and
         * the truncation would have silently dropped the tail assertion. */
        static char head[64 * 1024];
        static char tail[64 * 1024];
        /* The nested-runner captures below still need the WHOLE output —
         * --source-id/--source-record are compared exactly. Their size is
         * bounded by one test group's own logging, not by the source tree,
         * so a fixed buffer is honest here in a way it was not above. */
        static char out[1024 * 1024];
        char exe[PATH_MAX];
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        ASSERT(exe[0] != '\0');
        char command[3 * PATH_MAX + 320];
        struct tgs_runner_probe probe = {
            .exe = exe,
            .true_bin = true_bin,
            .command = command,
            .command_cap = sizeof(command),
            .out = out,
            .out_cap = sizeof(out),
            .head = head,
            .head_cap = sizeof(head),
            .tail = tail,
            .tail_cap = sizeof(tail),
        };
        ASSERT(tgs_runner_positive_control(&probe) == 0);
        ASSERT(tgs_runner_positive_timing() == 0);
        ASSERT(tgs_runner_source_id(&probe) == 0);
        ASSERT(tgs_runner_source_record(&probe) == 0);
        ASSERT(tgs_runner_source_list(&probe) == 0);
        ASSERT(tgs_runner_two_ids(&probe) == 0);

        /* Exercise the runner's proof-contract/cache boundary with an
         * isolated regtest STRESS-contract group. The contract dispatch is the
         * behavior under test here; recursively running the roughly
         * 100-second reducer forward-progress acceptance twice only tested
         * that unrelated product behavior twice and dominated every exact
         * selector proof. */
        ASSERT(tgs_runner_proof_contract(&probe, source) == 0);
        ASSERT(tgs_runner_stress_env_unset(&probe) == 0);
        ASSERT(tgs_runner_activate_requires_exact(&probe) == 0);

        /* "test_api" is a valid exact id. Bare "api" is deliberately not:
         * accepting it here would restore the substring false-green. */
        ASSERT(tgs_runner_exact_refusals(&probe) == 0);

        /* Exercise the Make admission seam without running its recipe (and
         * therefore without recursively acquiring the checkout lock). */
        ASSERT(tgs_runner_make_api(&probe) == 0);

        /* The refusal is a parse-time $(error): make stops before printing
         * any recipe, so this leg is small and the head alone carries it. */
        ASSERT(tgs_runner_make_api_missing(&probe) == 0);
        ASSERT(tgs_runner_make_comma_list(&probe) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Longest-expected-first dispatch ───────────────────────────────────── */

enum { TGS_WEIGHT_ROWS = 4096 };

static size_t tgs_catalog_index(const char *full_id)
{
    for (size_t i = 0; i < zcl_test_group_catalog_count(); i++)
        if (strcmp(zcl_test_group_catalog_at(i), full_id) == 0)
            return i;
    return SIZE_MAX;
}

static bool tgs_write_file(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return false;
    bool ok = fputs(text, fp) >= 0;
    return fclose(fp) == 0 && ok;
}

/* Test targets default to parallel prerequisite builds. A caller's -j reaches
 * the recursive make through MAKEFLAGS, so the recursive line must carry a
 * default -j only when make got none, and never a second one. */
static int test_exact_default_parallel_jobs(void)
{
    int failures = 0;
    TEST("t-fast-exact recursion defaults to -j only when make got no -j") {
        const char *jobs[] = {"", "-j3"};
        for (size_t i = 0; i < 2; i++) {
            char command[1024], head[1], tail[4096];
            /* Make executes recursive lines even under -n. Observe the child's
             * argv after the checkout lock, without parsing its build graph. */
            int n = snprintf(command, sizeof(command),
                "env -u MAKEFLAGS -u MFLAGS make -n %s t-fast-exact ONLY=api "
                "MAKE='echo tgs-child' BUILD_SOURCE_RECORD='%s 1 %s' 2>&1",
                jobs[i], zcl_build_source_id_sha256(), zcl_build_source_mutation_sha256());
            ASSERT(n > 0 && (size_t)n < sizeof(command));
            ASSERT(capture_command_ends(command, head, sizeof(head), tail, sizeof(tail)) == 0);

            const char prefix[] = "\ntgs-child --no-print-directory ";
            char *args = strstr(tail, prefix);
            ASSERT(args != NULL);
            args += sizeof(prefix) - 1;
            args[strcspn(args, "\n")] = '\0';
            if (!jobs[i][0]) {
                ASSERT(strncmp(args, "-j", 2) == 0);
                args += 2;
                size_t digits = strspn(args, "0123456789");
                ASSERT(digits > 0 && args[digits] == ' ');
                args += digits + 1;
            }
            const char target[] = "t-fast-exact-locked ";
            ASSERT(strncmp(args, target, sizeof(target) - 1) == 0);
            ASSERT(strstr(args, " -j") == NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_exact_verifier_prerequisites(void)
{
    int failures = 0;
    TEST("fast selections avoid eager verifier; consumer ensure honors platform support") {
        const char *true_bin = tgs_fixture_executable("/usr/bin/true", "/bin/true");
        const char *false_bin = tgs_fixture_executable("/usr/bin/false", "/bin/false");
        ASSERT(true_bin != NULL && false_bin != NULL);
        char command[4096], out[4096], root[256], stamp[320], fresh[160], child[320];
#if defined(_WIN32)
        /* No qualified package verifier: Make deliberately does no work. */
        const int rebuild_rc = 0;
#else
        /* A supported host must rebuild stale/missing helpers or refuse. */
        const int rebuild_rc = 2;
#endif
        /* Inspect the database through the help query goal. Naming an
         * internal locked goal refuses in a native proof without an inherited
         * checkout lock; naming its public goal can execute recursive makes
         * even under -q. Neither is needed to inspect this prerequisite row. */
        int n = snprintf(command, sizeof(command),
            "env -u ZCL_CHECKOUT_LOCK_HELD make --no-print-directory -qp help "
            "EXACT_ONLY_MATCHED=test_zcode_store "
            "TEST_PARALLEL_FAST_CANDIDATE=%s "
            "BUILD_EPOCH_KEY_TOOL=%s "
            "BUILD_SOURCE_RECORD='%s 1 %s' 2>/dev/null | "
            "sed -n '/^t-fast-locked: /p;/^t-fast-exact-locked: /p;"
            "/^ZCL_EPOCH_PROFILES :=/p;/^ZCL_FROZEN_TOOLCHAIN_ARGS :=/p'",
            true_bin, false_bin, zcl_build_source_id_sha256(), zcl_build_source_mutation_sha256());
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT(capture_command(command, out, sizeof(out)) == 0);
        ASSERT(strstr(out, "t-fast-exact-locked:") != NULL);
        ASSERT(strstr(out, "t-fast-locked:") != NULL);
        ASSERT(strstr(out, "dev-package-verifier-ensure") == NULL);
        ASSERT(strstr(out, "ZCL_EPOCH_PROFILES := \n") != NULL);
        ASSERT(strstr(out, "ZCL_FROZEN_TOOLCHAIN_ARGS := \n") != NULL);

        test_make_tmpdir(root, sizeof(root), "test_group_selector", "verifier_ensure");
        n = snprintf(stamp, sizeof(stamp), "%s/ready", root);
        ASSERT(n > 0 && (size_t)n < sizeof(stamp));
        n = snprintf(fresh, sizeof(fresh), "%s 1 %s\n",
            zcl_build_source_id_sha256(), zcl_build_source_mutation_sha256());
        ASSERT(n > 0 && (size_t)n < sizeof(fresh));
        ASSERT(tgs_write_file(stamp, fresh));
        n = snprintf(child, sizeof(child), "%s/child-make.sh", root);
        ASSERT(n > 0 && (size_t)n < sizeof(child));
        ASSERT(tgs_write_file(child,
            "#!/bin/sh\nprintf 'TGS_CHILD_ARGS=%s\\n' \"$*\"\nexit 1\n"));
        n = snprintf(command, sizeof(command),
            "make --no-print-directory dev-package-verifier-ensure "
            "DEV_PACKAGE_VERIFY_BIN=%s DEV_PACKAGE_VERIFY_ENSURE_STAMP='%s' "
            "MAKE='sh %s' BUILD_EPOCH_KEY_TOOL=%s BUILD_SOURCE_RECORD='%s 1 %s' 2>&1",
            true_bin, stamp, child, false_bin, zcl_build_source_id_sha256(), zcl_build_source_mutation_sha256());
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT(capture_command(command, out, sizeof(out)) == 0);
        ASSERT(tgs_write_file(stamp, "stale source identity\n"));
        ASSERT(capture_command(command, out, sizeof(out)) == rebuild_rc);
#if !defined(_WIN32)
        ASSERT(strstr(out, "TGS_CHILD_ARGS=--no-print-directory dev-package-verifier\n") != NULL);
#endif
        ASSERT(tgs_write_file(stamp, fresh));
        n = snprintf(command, sizeof(command),
            "make --no-print-directory dev-package-verifier-ensure "
            "DEV_PACKAGE_VERIFY_BIN='%s/missing' DEV_PACKAGE_VERIFY_ENSURE_STAMP='%s' "
            "MAKE='sh %s' BUILD_EPOCH_KEY_TOOL=%s BUILD_SOURCE_RECORD='%s 1 %s' 2>&1",
            root, stamp, child, false_bin, zcl_build_source_id_sha256(), zcl_build_source_mutation_sha256());
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT(capture_command(command, out, sizeof(out)) == rebuild_rc);
#if !defined(_WIN32)
        ASSERT(strstr(out, "TGS_CHILD_ARGS=--no-print-directory dev-package-verifier\n") != NULL);
#endif
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_inventory_standalone_admission(void)
{
    int failures = 0;
    TEST("inventory generation skips node epochs and depfiles without skipping preparation") {
        const char *fail = tgs_fixture_executable("/usr/bin/false", "/bin/false");
        ASSERT(fail != NULL);
        char command[4096], out[4096];
        int n = snprintf(command, sizeof(command),
            "env -u MAKEFLAGS -u MFLAGS make --no-print-directory -qp docs-capability-inventory "
            "BUILD_EPOCH_KEY_TOOL=%s BUILD_SOURCE_RECORD='%s 1 %s' 2>/dev/null | "
            "sed -n '/^ZCL_EPOCH_PROFILES :=/p;/^ZCL_DEPFILE_PROFILES :=/p;"
            "/^ZCL_FROZEN_TOOLCHAIN_ARGS :=/p;/^ZCL_INVENTORY_LINT_ONLY :=/p;"
            "/^ZCL_BOOTSTRAP_HELPER_ONLY :=/p;/^docs-capability-inventory: /p'",
            fail, zcl_build_source_id_sha256(), zcl_build_source_mutation_sha256());
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT(capture_command(command, out, sizeof(out)) == 0);
        ASSERT(strstr(out, "ZCL_EPOCH_PROFILES := \n") != NULL);
        ASSERT(strstr(out, "ZCL_DEPFILE_PROFILES := \n") != NULL);
        ASSERT(strstr(out, "ZCL_FROZEN_TOOLCHAIN_ARGS := \n") != NULL);
        ASSERT(strstr(out, "ZCL_INVENTORY_LINT_ONLY := 1") == NULL);
        ASSERT(strstr(out, "ZCL_BOOTSTRAP_HELPER_ONLY := 1") == NULL);
        ASSERT(strstr(out, "docs-capability-inventory: build/bin/gen_capability_inventory") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_epoch_query_fallback(void)
{
    int failures = 0;
    TEST("epoch admission: mixed, unknown and compiling goals still require the epoch tool") {
        const char *fail = tgs_fixture_executable("/usr/bin/false", "/bin/false");
        ASSERT(fail != NULL);
        const char *goals[] = {"help dev-package-verifier-ensure",
                                "tgs_unknown_epoch_goal", "dev-package-verifier",
                                "docs-capability-inventory help", "docs-capability-inventory build-only",
                                "docs-capability-inventory-unknown"};
        for (size_t i = 0; i < sizeof(goals) / sizeof(goals[0]); i++) {
            char command[4096], out[4096];
            int n = snprintf(command, sizeof(command),
                "env -u MAKEFLAGS -u MFLAGS make --no-print-directory -n %s BUILD_EPOCH_KEY_TOOL=%s "
                "BUILD_SOURCE_RECORD='%s 1 %s' 2>&1", goals[i], fail,
                zcl_build_source_id_sha256(), zcl_build_source_mutation_sha256());
            ASSERT(n > 0 && (size_t)n < sizeof(command));
            ASSERT(capture_command(command, out, sizeof(out)) != 0);
            ASSERT(strstr(out, "compiler/toolchain fingerprint failed") != NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Offset of the runner's verbose "[dispatch] ... <name>" line, or SIZE_MAX.
 * Only dispatch lines count: the replayed transcript and the [done] lines
 * name the same groups in other orders. */
static size_t tgs_dispatch_pos(const char *out, const char *name)
{
    size_t name_len = strlen(name);
    for (const char *line = out; line && *line;) {
        const char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line) : strlen(line);
        if (strncmp(line, "[dispatch", 9) == 0 && len > name_len &&
            line[len - name_len - 1] == ' ' &&
            memcmp(line + len - name_len, name, name_len) == 0)
            return (size_t)(line - out);
        line = end ? end + 1 : NULL;
    }
    return SIZE_MAX;
}

static int test_dispatch_order_pure(void)
{
    int failures = 0;
    TEST("dispatch order: longest-expected-first, stable ties, zeros keep catalog order") {
        const unsigned w[] = {0, 5, 0, 90, 5, 65};
        const size_t want[] = {3, 5, 1, 4, 0, 2};
        size_t order[6];
        zcl_test_group_order_longest_first(w, 6, order);
        for (size_t i = 0; i < 6; i++)
            ASSERT_EQ(order[i], want[i]);
        const unsigned zeros[4] = {0};
        zcl_test_group_order_longest_first(zeros, 4, order);
        for (size_t i = 0; i < 4; i++)
            ASSERT_EQ(order[i], i);
        zcl_test_group_order_longest_first(NULL, 4, order);
        for (size_t i = 0; i < 4; i++)
            ASSERT_EQ(order[i], i);
        const bool priority[] = {true, false, true, false, false, false};
        const size_t expected[] = {0, 2, 3, 5, 1, 4};
        zcl_test_group_order_failure_first(w, priority, 6, order);
        for (size_t i = 0; i < 6; i++) ASSERT_EQ(order[i], expected[i]);
        PASS();
    } _test_next:;
    return failures;
}

static int test_failure_priority_history(void)
{
    int failures = 0;
    TEST("failure priority: bound exact selected group and changed path") {
        struct zcl_dev_proof_history_failure f = {0};
        f.classification = ZCL_PROOF_HISTORY_FAILURE;
        f.attempt_binding_valid = true;
        snprintf(f.digest, sizeof(f.digest), "test test_hex_codec: FAIL at x.c:7");
        const char *prior[] = {"engine/x.c", "tests/x.c"};
        const char *changed[] = {"engine/x.c"};
        const char *selected[] = {"test_hex_codec", "test_codec_cursor"};
        char group[96];
        ASSERT_EQ(zcl_dev_proof_failure_priority_match(&f, prior, 2, changed, 1,
                  selected, 2, group, sizeof(group)), ZCL_FAILURE_PRIORITY_MATCH);
        ASSERT_STR_EQ(group, "test_hex_codec");
        const char *other[] = {"engine/y.c"};
        ASSERT_EQ(zcl_dev_proof_failure_priority_match(&f, prior, 2, other, 1,
                  selected, 2, group, sizeof(group)), ZCL_FAILURE_PRIORITY_NO_MATCH);
        ASSERT_EQ(zcl_dev_proof_failure_priority_match(&f, prior, 2, changed, 1,
                  selected + 1, 1, group, sizeof(group)), ZCL_FAILURE_PRIORITY_NO_MATCH);
        f.attempt_binding_valid = false;
        ASSERT_EQ(zcl_dev_proof_failure_priority_match(&f, prior, 2, changed, 1,
                  selected, 2, group, sizeof(group)), ZCL_FAILURE_PRIORITY_INVALID);
        f.attempt_binding_valid = true;
        snprintf(f.digest, sizeof(f.digest), "test test_hex_codec_spoof: FAIL");
        ASSERT_EQ(zcl_dev_proof_failure_priority_match(&f, prior, 2, changed, 1,
                  selected, 2, group, sizeof(group)), ZCL_FAILURE_PRIORITY_INVALID);
        const char *unsafe[] = {"../engine/x.c"};
        ASSERT_EQ(zcl_dev_proof_failure_priority_match(&f, unsafe, 1, changed, 1,
                  selected, 2, group, sizeof(group)), ZCL_FAILURE_PRIORITY_INVALID);
        memset(f.digest, 'x', sizeof(f.digest));
        ASSERT_EQ(zcl_dev_proof_failure_priority_match(&f, prior, 2, changed, 1,
                  selected, 2, group, sizeof(group)), ZCL_FAILURE_PRIORITY_INVALID);
        PASS();
    } _test_next:;
    return failures;
}

static bool tgs_write_weight_timing(const char *path)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    bool ok = fprintf(fp, "{\"schema\":\"zcl.test_timing.v1\",\"groups_cached\":0,\"groups\":[") > 0;
    size_t n = zcl_test_group_catalog_count();
    bool first = true;
    for (size_t i = 0; ok && i < n; i++) {
        const char *name = zcl_test_group_catalog_at(i);
        if (!strcmp(name, "test_onion_pair_watch_live") || !strcmp(name, "test_dev_land")) continue;
        int ms = !strcmp(name, "test_hex_codec") ? 20000 : 1000;
        int rc = !strcmp(name, "test_native_tunnel_export") ? 1 : 0;
        ok = fprintf(fp, "%s{\"name\":\"%s\",\"ms\":%d,\"rc\":%d,\"measured\":true,\"cached\":false}",
                     first ? "" : ",", name, ms, rc) > 0;
        first = false;
    }
    if (ok) ok = fputs("]}", fp) >= 0;
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static bool tgs_write_duplicate_timing(const char *path, size_t n)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    bool ok = fprintf(fp, "{\"schema\":\"zcl.test_timing.v1\",\"groups_cached\":0,\"groups\":[") > 0;
    for (size_t i = 0; ok && i < n; i++)
        ok = fprintf(fp, "%s{\"name\":\"test_hex_codec\",\"ms\":1000,\"rc\":0,\"measured\":true,\"cached\":false}",
                     i ? "," : "") > 0;
    if (ok) ok = fputs("]}", fp) >= 0;
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static bool tgs_file_equals(const char *path, const char *expected)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    char buf[128];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    bool ok = !ferror(fp) && feof(fp);
    if (fclose(fp) != 0) ok = false;
    buf[n] = '\0';
    return ok && !strcmp(buf, expected);
}

static int test_dispatch_weights_regenerate(void)
{
    int failures = 0;
    TEST("dispatch weights: retain unobserved but replace measured and omit umbrellas") {
        char root[PATH_MAX], timing[PATH_MAX + 32], weights[PATH_MAX + 32], why[256];
        static unsigned w[TGS_WEIGHT_ROWS];
        test_make_tmpdir(root, sizeof(root), "tgs_weights", "regen");
        ASSERT(snprintf(timing, sizeof timing, "%s/timing.json", root) > 0);
        ASSERT(snprintf(weights, sizeof weights, "%s/weights.tsv", root) > 0);
        ASSERT(tgs_write_weight_timing(timing));
        ASSERT(tgs_write_file(weights, "test_hex_codec\t200\ntest_build_profile\t200\n"
               "test_onion_pair_watch_live\t28\ntest_native_tunnel_export\t77\n"
               "test_dev_land\t418\ntest_retired_example\t55\n"));
        size_t rows = 0, n = zcl_test_group_catalog_count();
        ASSERT(n <= TGS_WEIGHT_ROWS);
        ASSERT(zcl_test_group_weights_render(timing, weights, &rows, why, sizeof why));
        ASSERT_EQ(zcl_test_group_weights_read(weights, w, n), rows);
        ASSERT_EQ(w[tgs_catalog_index("test_hex_codec")], 20u);
        ASSERT_EQ(w[tgs_catalog_index("test_build_profile")], 0u);
        ASSERT_EQ(w[tgs_catalog_index("test_onion_pair_watch_live")], 28u);
        ASSERT_EQ(w[tgs_catalog_index("test_native_tunnel_export")], 77u);
        ASSERT_EQ(w[tgs_catalog_index("test_dev_land")], 0u);
        ASSERT(!zcl_test_group_weights_render(timing, root, &rows, why, sizeof why));
        ASSERT_STR_EQ(why, "previous weights cannot be read");
        const char *prior = "test_onion_pair_watch_live\t28\n";
        ASSERT(tgs_write_file(weights, prior));
        ASSERT(tgs_write_duplicate_timing(timing, n));
        ASSERT(!zcl_test_group_weights_render(timing, weights, &rows, why, sizeof why));
        ASSERT_STR_EQ(why, "run measured under half the distinct catalog; need a full run");
        ASSERT(tgs_file_equals(weights, prior));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dispatch_weights_framing(void)
{
    int failures = 0;
    TEST("dispatch weights: NUL row cannot drain next row or hide suffix") {
        static unsigned w[TGS_WEIGHT_ROWS];
        static const char bytes[] =
            "x\0\n"
            "test_chain\t7\n"
            "test_chain\t8\rjunk\n"
            "test_chain\t9\0junk";
        size_t n = zcl_test_group_catalog_count();
        ASSERT(n > 0 && n <= TGS_WEIGHT_ROWS);
        char root[PATH_MAX], path[PATH_MAX + 32];
        test_make_tmpdir(root, sizeof(root), "tgs_weights", "framing");
        int len = snprintf(path, sizeof(path), "%s/weights.tsv", root);
        ASSERT(len > 0 && (size_t)len < sizeof(path));
        FILE *fp = fopen(path, "wb");
        ASSERT(fp != NULL);
        size_t written = fwrite(bytes, 1, sizeof(bytes) - 1, fp);
        int closed = fclose(fp);
        ASSERT_EQ(written, sizeof(bytes) - 1);
        ASSERT_EQ(closed, 0);
        ASSERT_EQ(zcl_test_group_weights_read(path, w, n), (size_t)1);
        ASSERT_EQ(w[tgs_catalog_index("test_chain")], 7u);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dispatch_weights_read(void)
{
    int failures = 0;
    TEST("dispatch weights: malformed, unknown, missing rows weigh 0; last duplicate wins") {
        static unsigned w[TGS_WEIGHT_ROWS];
        static char text[1024];
        size_t n = zcl_test_group_catalog_count();
        ASSERT(n > 0 && n <= TGS_WEIGHT_ROWS);
        char root[PATH_MAX], path[PATH_MAX + 32];
        test_make_tmpdir(root, sizeof(root), "tgs_weights", "read");
        int len = snprintf(path, sizeof(path), "%s/weights.tsv", root);
        ASSERT(len > 0 && (size_t)len < sizeof(path));
        char overlong[301];
        memset(overlong, 'x', 300);
        overlong[300] = '\0';
        len = snprintf(text, sizeof(text),
                       "# comment\ttest_hex_codec\t40\n"
                       "test_codec_cursor\t9\n"
                       "test_no_such_group_zz\t50\n"
                       "test_hex_codec\tabc\n"
                       "test_byte_order_codec\t12x\n"
                       "\t30\n"
                       "test_determinism\t99999999\n"
                       "%s\t7\n"
                       "test_base_foundation\t3\n"
                       "test_base_foundation\t4\r\n"
                       "test_chain\t7", overlong);
        ASSERT(len > 0 && (size_t)len < sizeof(text));
        ASSERT(tgs_write_file(path, text));
        ASSERT_EQ(zcl_test_group_weights_read(path, w, n), (size_t)4);
        ASSERT_EQ(w[tgs_catalog_index("test_codec_cursor")], 9u);
        ASSERT_EQ(w[tgs_catalog_index("test_base_foundation")], 4u);
        ASSERT_EQ(w[tgs_catalog_index("test_chain")], 7u);
        ASSERT_EQ(w[tgs_catalog_index("test_hex_codec")], 0u);
        ASSERT_EQ(w[tgs_catalog_index("test_byte_order_codec")], 0u);
        ASSERT_EQ(w[tgs_catalog_index("test_determinism")], 0u);
        /* A table that is not the catalog's shape is never indexed. */
        ASSERT_EQ(zcl_test_group_weights_read(path, w, n - 1), (size_t)0);
        ASSERT_EQ(w[tgs_catalog_index("test_codec_cursor")], 0u);
        ASSERT(snprintf(path, sizeof(path), "%s/absent.tsv", root) > 0);
        ASSERT_EQ(zcl_test_group_weights_read(path, w, n), (size_t)0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Run the real runner from a scratch cwd whose tools/dev/ holds `weights`
 * (NULL = no weights file) over two cheap groups on one worker, so dispatch
 * order is observable in its verbose transcript. */
static int tgs_run_weighted(const char *root, const char *weights, const char *priority,
                            char *out, size_t cap)
{
    char dir[PATH_MAX + 32], path[PATH_MAX + 64], exe[PATH_MAX];
    char command[3 * PATH_MAX];
    if (snprintf(dir, sizeof(dir), "%s/tools", root) <= 0 ||
        (mkdir(dir, 0755) != 0 && errno != EEXIST) ||
        snprintf(dir, sizeof(dir), "%s/tools/dev", root) <= 0 ||
        (mkdir(dir, 0755) != 0 && errno != EEXIST) ||
        snprintf(path, sizeof(path), "%s/test_group_weights.tsv", dir) <= 0)
        return -1;
    (void)remove(path);
    if ((weights && !tgs_write_file(path, weights)) ||
        !os_proc_exe_path(exe, sizeof(exe)))
        return -1;
    int n = snprintf(command, sizeof(command),
                     "cd '%s' && '%s' --jobs=1 --verbose --no-cache "
                     "--exact=test_hex_codec,test_codec_cursor %s 2>&1",
                     root, exe, priority ? priority : "");
    if (n <= 0 || (size_t)n >= sizeof(command))
        return -1;
    return capture_command(command, out, cap);
}

#if !defined(_WIN32)
static bool tgs_priority_fixture_run(const char *root, const char *scratch,
    const char *const *changed, char *out, size_t cap, char *newest, size_t newest_cap)
{
    char saved[256] = "";
    const char *prior = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    bool had = prior != NULL;
    if (had && strlen(prior) >= sizeof(saved)) return false;
    if (had) snprintf(saved, sizeof(saved), "%s", prior);
    if (setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) != 0) return false;
    bool ok = zcl_dev_proof_test_failure_priority_choice(root, scratch,
        "test_hex_codec,test_codec_cursor", changed, 1, out, cap, newest, newest_cap);
    int restored = had ? setenv("ZCL_DEVLOOP_TEST_PROCESS", saved, 1)
                       : unsetenv("ZCL_DEVLOOP_TEST_PROCESS");
    return ok && restored == 0;
}

static bool tgs_priority_git(const char *root, const char *args, char *out, size_t cap)
{
    char command[2 * PATH_MAX];
    int n = snprintf(command, sizeof(command), "git -C '%s' %s 2>&1", root, args);
    if (n <= 0 || (size_t)n >= sizeof(command) || capture_command(command, out, cap) != 0)
        return false;
    out[strcspn(out, "\r\n")] = '\0';
    return true;
}

static bool tgs_priority_timed_attempt(const char *root, const char *local,
                                       const char *base, int when, const char *group)
{
    char attempt[PATH_MAX], request[PATH_MAX + 32], body[320];
    if (!zcl_dev_proof_test_failure_attempt_prepare(root, local, base, attempt, sizeof(attempt)) ||
        snprintf(request, sizeof(request), "%s/request", attempt) >= (int)sizeof(request) ||
        snprintf(body, sizeof(body), "zcl.dev_proof_request.v1\n%s\n%s\n%d\n1\n", local, base, when) >= (int)sizeof(body) ||
        !tgs_write_file(request, body)) return false;
    if (snprintf(body, sizeof body, "child_proof_failed_exit_1\ntest %s: FAIL at changed.c:1", group) >= (int)sizeof body) return false;
    return zcl_dev_proof_test_failure_attempt_settle(root, local, base, attempt, body);
}

static int test_priority_recent_history(void)
{
    int failures = 0;
    TEST("failure priority: newest relevant request gets the bounded diff budget") {
        char root[PATH_MAX], canonical[PATH_MAX], path[PATH_MAX + 128], scratch[PATH_MAX + 64];
        char base[128], first[128], second[128], priority[256];
        char out[4096];
        test_make_tmpdir(root, sizeof(root), "tgs_priority", "recent");
        ASSERT(realpath(root, canonical));
        ASSERT(tgs_priority_git(canonical, "init -q", out, sizeof(out)));
        snprintf(path, sizeof(path), "%s/base.c", canonical);
        ASSERT(tgs_write_file(path, "base\n"));
        ASSERT(tgs_priority_git(canonical, "add base.c", out, sizeof(out)));
        ASSERT(tgs_priority_git(canonical, "-c user.name=fixture -c user.email=fixture@invalid commit -qm base --no-gpg-sign", out, sizeof(out)));
        ASSERT(tgs_priority_git(canonical, "rev-parse HEAD", base, sizeof(base)));
        snprintf(path, sizeof(path), "%s/first.c", canonical);
        ASSERT(tgs_write_file(path, "first\n"));
        ASSERT(tgs_priority_git(canonical, "add first.c", out, sizeof(out)));
        ASSERT(tgs_priority_git(canonical, "-c user.name=fixture -c user.email=fixture@invalid commit -qm first --no-gpg-sign", out, sizeof(out)));
        ASSERT(tgs_priority_git(canonical, "rev-parse HEAD", first, sizeof(first)));
        ASSERT(tgs_priority_git(canonical, "checkout -q --detach HEAD^", out, sizeof(out)));
        snprintf(path, sizeof(path), "%s/second.c", canonical);
        ASSERT(tgs_write_file(path, "second\n"));
        ASSERT(tgs_priority_git(canonical, "add second.c", out, sizeof(out)));
        ASSERT(tgs_priority_git(canonical, "-c user.name=fixture -c user.email=fixture@invalid commit -qm second --no-gpg-sign", out, sizeof(out)));
        ASSERT(tgs_priority_git(canonical, "rev-parse HEAD", second, sizeof(second)));
        ASSERT(strcmp(first, second) != 0);
        bool first_newer = strcmp(first, second) > 0;
        const char *old = first_newer ? second : first;
        const char *recent = first_newer ? first : second;
        const char *changed[] = {first_newer ? "first.c" : "second.c"};
        for (int i = 0; i < 17; i++) ASSERT(tgs_priority_timed_attempt(canonical, old, base, 10, "test_hex_codec"));
        ASSERT(tgs_priority_timed_attempt(canonical, recent, base, 20, "test_hex_codec"));
        snprintf(scratch, sizeof(scratch), "%s/priority-diff", canonical);
        ASSERT(tgs_priority_fixture_run(canonical, scratch, changed, priority, sizeof(priority), NULL, 0));
        ASSERT_STR_EQ(priority, "test_hex_codec");
        ASSERT(tgs_priority_timed_attempt(canonical, recent, base, 30, "test_codec_cursor"));
        char newest[256];
        ASSERT(tgs_priority_fixture_run(canonical, scratch, changed, priority, sizeof(priority), newest, sizeof newest));
        ASSERT_STR_EQ(priority, "test_hex_codec,test_codec_cursor");
        ASSERT_STR_EQ(newest, "test_codec_cursor");
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}


static int test_priority_bound_history_dispatch(void)
{
    int failures = 0;
    TEST("failure priority: actual bound archive and changed Git paths drive real dispatch") {
        char root[PATH_MAX], canonical[PATH_MAX], path[PATH_MAX + 128], scratch[PATH_MAX + 64];
        static char out[1024 * 1024];
        char base[128], local[128], attempt[PATH_MAX], legacy[PATH_MAX], priority[256], flag[300];
        test_make_tmpdir(root, sizeof(root), "tgs_priority", "history");
        ASSERT(realpath(root, canonical) != NULL);
        ASSERT(tgs_priority_git(canonical, "init -q", out, sizeof(out)));
        snprintf(path, sizeof(path), "%s/changed.c", canonical);
        ASSERT(tgs_write_file(path, "old\n"));
        ASSERT(tgs_priority_git(canonical, "add changed.c", out, sizeof(out)));
        ASSERT(tgs_priority_git(canonical, "-c user.name=fixture -c user.email=fixture@invalid commit -qm base --no-gpg-sign", out, sizeof(out)));
        ASSERT(tgs_priority_git(canonical, "rev-parse HEAD", base, sizeof(base)));
        ASSERT(tgs_write_file(path, "new\n"));
        ASSERT(tgs_priority_git(canonical, "add changed.c", out, sizeof(out)));
        ASSERT(tgs_priority_git(canonical, "-c user.name=fixture -c user.email=fixture@invalid commit -qm local --no-gpg-sign", out, sizeof(out)));
        ASSERT(tgs_priority_git(canonical, "rev-parse HEAD", local, sizeof(local)));
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(canonical, local, base,
                                                          attempt, sizeof(attempt)));
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(canonical, local, base, attempt,
               "child_proof_failed_exit_1\ntest test_hex_codec: FAIL at changed.c:1"));
        snprintf(scratch, sizeof(scratch), "%s/priority-diff", canonical);
        const char *changed[] = {"changed.c"}, *other[] = {"other.c"};
        ASSERT(tgs_priority_fixture_run(canonical, scratch, changed, priority, sizeof(priority), NULL, 0));
        ASSERT_STR_EQ(priority, "test_hex_codec");
        snprintf(flag, sizeof(flag), "--failure-priority=%s", priority);
        ASSERT(tgs_run_weighted(canonical, "test_codec_cursor\t9\n",
               flag, out, sizeof(out)) == 0);
        ASSERT(tgs_dispatch_pos(out, "test_hex_codec") < tgs_dispatch_pos(out, "test_codec_cursor"));
        ASSERT(tgs_priority_fixture_run(canonical, scratch, other, priority, sizeof(priority), NULL, 0));
        ASSERT_STR_EQ(priority, "");
        const char *fake = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        ASSERT(zcl_dev_proof_test_failure_attempt_prepare(canonical, fake, base, legacy, sizeof(legacy)));
        ASSERT(zcl_dev_proof_test_failure_attempt_settle(canonical, fake, base, legacy,
               "child_proof_failed_exit_1\ntest test_hex_codec: FAIL at changed.c:1"));
        snprintf(path, sizeof(path), "%s/logs/failure.txt", legacy);
        ASSERT(tgs_write_file(path, "child_proof_failed_exit_1\ntest test_hex_codec: FAIL at changed.c:1\n"));
        ASSERT(tgs_priority_fixture_run(canonical, scratch, changed, priority, sizeof(priority), NULL, 0));
        ASSERT_STR_EQ(priority, "test_hex_codec");
        struct zcl_dev_proof_status status = {0};
        ASSERT(zcl_dev_proof_status_read(canonical, local, base, &status));
        ASSERT(status.failure_identity.valid);
        snprintf(path, sizeof(path), "%s/.cache/zcl-dev-proof/attempts/%s/logs/failure.txt",
                 canonical, status.failure_identity.attempt);
        ASSERT(unlink(path) == 0 && symlink("../request", path) == 0);
        ASSERT(tgs_priority_fixture_run(canonical, scratch, changed, priority, sizeof(priority), NULL, 0));
        ASSERT_STR_EQ(priority, "");
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

#endif

static int test_runner_dispatches_longest_first(void)
{
    int failures = 0;
    TEST("runner: tracked weights dispatch longest-first; no weights keep catalog order") {
        static char out[1024 * 1024];
        char root[PATH_MAX];
        test_make_tmpdir(root, sizeof(root), "tgs_weights", "runner");
        /* Control: no weights file, catalog order (hex_codec is row 0). */
        int rc = tgs_run_weighted(root, NULL, NULL, out, sizeof(out));
        dump_bad_rc("unweighted runner", rc, 0, out);
        ASSERT(rc == 0);
        size_t hex = tgs_dispatch_pos(out, "test_hex_codec");
        size_t cursor = tgs_dispatch_pos(out, "test_codec_cursor");
        ASSERT(hex != SIZE_MAX && cursor != SIZE_MAX);
        ASSERT(hex < cursor);
        /* Weighted: the later, heavier row goes first. Garbage rows around
         * it weigh 0 and never fail the run. */
        rc = tgs_run_weighted(root,
                              "# weights\nnot a row\ntest_hex_codec\t-1\n"
                              "test_unknown_zz\t99\ntest_codec_cursor\t9\n", NULL,
                              out, sizeof(out));
        dump_bad_rc("weighted runner", rc, 0, out);
        ASSERT(rc == 0);
        ASSERT(selector_output_contains(out, "groups_failed=0"));
        hex = tgs_dispatch_pos(out, "test_hex_codec");
        cursor = tgs_dispatch_pos(out, "test_codec_cursor");
        ASSERT(hex != SIZE_MAX && cursor != SIZE_MAX);
        ASSERT(cursor < hex);
        rc = tgs_run_weighted(root, "test_codec_cursor\t9\n",
                              "--failure-priority=test_hex_codec", out, sizeof(out));
        ASSERT(rc == 0);
        hex = tgs_dispatch_pos(out, "test_hex_codec");
        cursor = tgs_dispatch_pos(out, "test_codec_cursor");
        ASSERT(hex != SIZE_MAX && cursor != SIZE_MAX && hex < cursor);
        ASSERT(selector_output_contains(out, "groups_failed=0"));
        rc = tgs_run_weighted(root, "test_codec_cursor\t9\n",
                              "--failure-priority=test_unknown_zz", out, sizeof(out));
        ASSERT(rc == 0);
        hex = tgs_dispatch_pos(out, "test_hex_codec");
        cursor = tgs_dispatch_pos(out, "test_codec_cursor");
        ASSERT(hex != SIZE_MAX && cursor != SIZE_MAX && cursor < hex);
        const char *ignored[] = {
            "--failure-priority=test_hex_codec,test_hex_codec",
            "--failure-priority=test_hex_codec,",
            "--failure-priority=test_byte_order_codec",
        };
        for (size_t i = 0; i < sizeof(ignored) / sizeof(ignored[0]); i++) {
            rc = tgs_run_weighted(root, "test_codec_cursor\t9\n", ignored[i], out, sizeof(out));
            ASSERT(rc == 0);
            hex = tgs_dispatch_pos(out, "test_hex_codec");
            cursor = tgs_dispatch_pos(out, "test_codec_cursor");
            ASSERT(hex != SIZE_MAX && cursor != SIZE_MAX && cursor < hex);
            ASSERT(tgs_dispatch_pos(out, "test_byte_order_codec") == SIZE_MAX);
        }
        /* Only malformed rows: catalog order again. */
        rc = tgs_run_weighted(root, "test_codec_cursor 9\n\x01\t\t\n", NULL,
                              out, sizeof(out));
        dump_bad_rc("malformed-weights runner", rc, 0, out);
        ASSERT(rc == 0);
        hex = tgs_dispatch_pos(out, "test_hex_codec");
        cursor = tgs_dispatch_pos(out, "test_codec_cursor");
        ASSERT(hex != SIZE_MAX && cursor != SIZE_MAX);
        ASSERT(hex < cursor);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* A deterministic exclusive child for the real runner's phase barrier test. */
int test_selector_exclusive_fixture(void)
{
    puts("selector exclusive fixture executed");
    return 0;
}

static bool tgs_cached_timings(void)
{
    struct json_value timing = {0};
    if (!selector_timing_read(&timing)) return false;
    const struct json_value *rows = json_get(&timing, "groups");
    bool ok = rows && rows->type == JSON_ARR && json_size(rows) == 2;
    for (size_t i = 0; ok && i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i), *ms = json_get(row, "ms");
        ok = json_get_bool(json_get(row, "cached")) &&
             !json_get_bool(json_get(row, "measured")) &&
             !json_get_bool(json_get(row, "timing_valid")) && ms && json_is_null(ms);
    }
    json_free(&timing);
    return ok;
}

static bool tgs_retry_timing(void)
{
    struct json_value timing = {0};
    if (!selector_timing_read(&timing)) return false;
    const struct json_value *rows = json_get(&timing, "groups");
    bool ok = rows && json_size(rows) == 2;
    for (size_t i = 0; ok && i < 2; i++) {
        const struct json_value *row = json_at(rows, i);
        const struct json_value *ms = row ? json_get(row, "ms") : NULL;
        ok = ms && ms->type == JSON_INT && json_get_int(ms) >= 0 &&
            json_get_bool(json_get(row, "measured")) &&
            json_get_bool(json_get(row, "timing_valid")) &&
            !json_get_bool(json_get(row, "cached"));
    }
    json_free(&timing);
    return ok;
}

static bool tgs_measured_timing(const struct json_value *row)
{
    const struct json_value *ms = json_get(row, "ms");
    return ms && ms->type == JSON_INT && json_get_int(ms) >= 0 &&
        json_get_bool(json_get(row, "measured")) &&
        json_get_bool(json_get(row, "timing_valid")) &&
        !json_get_bool(json_get(row, "cached"));
}

static bool tgs_both_phase_timings(void)
{
    struct json_value timing = {0};
    if (!selector_timing_read(&timing)) return false;
    const struct json_value *rows = json_get(&timing, "groups");
    bool pool = false, exclusive = false, ok = rows && rows->type == JSON_ARR;
    for (size_t i = 0; ok && i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        const char *name = json_get_str(json_get(row, "name"));
        if (!name || !tgs_measured_timing(row)) { ok = false; break; }
        if (strcmp(name, "test_hex_codec") == 0) pool = true;
        else if (strcmp(name, "test_selector_exclusive_fixture") == 0) exclusive = true;
        else ok = false;
    }
    json_free(&timing);
    return ok && pool && exclusive;
}

static bool tgs_interval_cpu(const char *out, const char *identity)
{
    const char *line = strstr(out, identity);
    const char *end = line ? strchr(line, '\n') : NULL;
#if defined(__linux__)
    const char *cpu = line ? strstr(line, "cpu_valid=1 cpu_user_us=") : NULL;
#else
    const char *cpu = line ? strstr(line, "cpu_valid=0 cpu_user_us=unknown cpu_system_us=unknown") : NULL;
#endif
    return end && cpu && cpu < end;
}

static int test_failure_priority_phase_barrier(void)
{
    int failures = 0;
    TEST("runner: pool priority cannot cross the exclusive pre-pass") {
        static char out[1024 * 1024];
        char root[PATH_MAX], exe[PATH_MAX], command[3 * PATH_MAX];
        test_make_tmpdir(root, sizeof(root), "tgs_priority", "phase");
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        int n = snprintf(command, sizeof(command),
            "cd '%s' && '%s' --jobs=1 --verbose --no-cache "
            "--exact=test_hex_codec,test_selector_exclusive_fixture "
            "--failure-priority=test_hex_codec 2>&1", root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT(capture_command(command, out, sizeof(out)) == 0);
        const char *exclusive = strstr(out, "[exclusive]");
        const char *done = strstr(out, "test_parallel: exclusive pass done groups=1");
        const char *dispatch = strstr(out, "[dispatch]");
        ASSERT(exclusive && done && dispatch && exclusive < done && done < dispatch);
        ASSERT(tgs_interval_cpu(out, "attempt_interval group=test_selector_exclusive_fixture phase=exclusive attempt=1 "));
        const char *fixture = strstr(exclusive, "test_selector_exclusive_fixture");
        ASSERT(fixture && fixture < done);
        ASSERT(strstr(out, "selector exclusive fixture executed") != NULL);
        ASSERT(tgs_dispatch_pos(out, "test_hex_codec") != SIZE_MAX);
        ASSERT(tgs_both_phase_timings());
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_failure_priority_cached_groups(char source[PATH_MAX])
{
    int failures = 0;
    static char first[1024 * 1024], out[1024 * 1024];
    char root[PATH_MAX] = {0};
    first[0] = out[0] = '\0';
    TEST("runner: priority never dispatches an already cached group") {
        char exe[PATH_MAX], command[4 * PATH_MAX];
        ASSERT(tgs_open_cache_probe(source, root, "tgs_priority"));
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        int n = snprintf(command, sizeof(command),
            TGS_PROBE_ENV "ZCL_TESTCACHE_STORE_ROOT='%s' ZCL_DEV_SOURCE_ROOT='%s' "
            "'%s' --jobs=1 --verbose --cache --exact=test_hex_codec,test_codec_cursor "
            "--failure-priority=test_hex_codec 2>&1", root, source, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        char tail[8192];
        ASSERT(capture_command_ends_mode(command, first, sizeof(first), tail,
                                        sizeof(tail), "priority cache first run") == 0);
        ASSERT(strstr(first, "groups_ran=2 groups_cached=0") != NULL);
        ASSERT(capture_command_ends_mode(command, out, sizeof(out), tail,
                                        sizeof(tail), "priority cache second run") == 0);
        ASSERT(strstr(out, "groups_cached=2") != NULL);
        ASSERT(tgs_cached_timings());
        ASSERT(tgs_dispatch_pos(out, "test_hex_codec") == SIZE_MAX);
        ASSERT(tgs_dispatch_pos(out, "test_codec_cursor") == SIZE_MAX);
    } _test_next:;
    failures = tgs_close_cache_probe(source, root, failures);
    if (failures) {
        fprintf(stderr, "priority cache first run:\n%s\nsecond run:\n%s\n", first, out);
    } else PASS();
    return failures;
}

static int test_runner_build_needs_selection(void)
{
    int failures = 0;
    TEST("runner build needs distinguish invalid selection from no needs") {
        char exe[PATH_MAX], command[PATH_MAX + 128], out[512];
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        ASSERT(strpbrk(exe, "'\r\n") == NULL);
        const struct {
            const char *selector;
            int status;
            const char *stdout_text;
        } cases[] = {
            {"--only=test_jsonqq", 2, ""},
            {"--only=", 2, ""},
            {"--exact=test_jsonq,test_jsonqq", 2, ""},
            {"--only=test_jsonq", 0, "jsonq build/bin/jsonq\nz23 build/bin/z23\n"},
            {"--only=test_hex_codec", 0, ""},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            int n = snprintf(command, sizeof(command),
                             "'%s' --list-build-needs %s", exe,
                             cases[i].selector);
            ASSERT(n > 0 && (size_t)n < sizeof(command));
            ASSERT_EQ(capture_command(command, out, sizeof(out)),
                      cases[i].status);
            ASSERT_STR_EQ(out, cases[i].stdout_text);
        }
        const char *modes[] = {"--only=", "--exact="};
        for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
            int n = snprintf(command, sizeof(command),
                             "'%s' --list-build-needs %stest_proof_ticket_reuse", exe, modes[i]);
            ASSERT(n > 0 && (size_t)n < sizeof(command));
            ASSERT_EQ(capture_command(command, out, sizeof(out)), 0);
            ASSERT(strstr(out, "dev-package-verifier-ensure ") == NULL);
            n = snprintf(command, sizeof(command),
                         "'%s' --list-build-needs %stest_zcode_package_registry", exe, modes[i]);
            ASSERT(n > 0 && (size_t)n < sizeof(command));
            ASSERT_EQ(capture_command(command, out, sizeof(out)), 0);
#if !defined(_WIN32)
            ASSERT(strstr(out, "dev-package-verifier-ensure build/bin/z23-package-verify-dev\n") != NULL);
#endif
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_compile_scope_proof(void)
{
    int failures = 0;
    TEST("compile scope proof narrows one complete TU and keeps refusals") {
        char out[512];
        int rc = capture_command("tools/agent_fast_ci.sh compile-scope-selftest",
                                 out, sizeof(out));
        ASSERT_EQ(rc, 0);
        ASSERT(strstr(out, "affected_translation_units") != NULL ||
               strstr(out, "PASS compile-scope-selftest affected") != NULL);
        ASSERT(strstr(out, "proof_observation_conflict") != NULL);
        ASSERT(strstr(out, "closure_incomplete") != NULL);
        ASSERT(strstr(out, "missing_receipt") != NULL);
        ASSERT(strstr(out, "verify_record_recipes=0") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* build/test-verdict.json renderer (test_verdict_json.h): exact bytes for the
 * zero, two, over-cap and quote-bearing cases the verdict file must hold. */
static struct test_verdict_doc verdict_doc_base(void)
{
    struct test_verdict_doc doc = {
        .mode = "cold", .groups_total = 3, .groups_ran = 3,
        .groups_cached = 0, .self_skips = 0, .groups_failed = 0,
        .failed_names = NULL, .failed_names_count = 0,
        .toolkey = "abc123", .devbuild_lane = NULL, .ended_unix = 1234,
    };
    return doc;
}

/* One TEST per function: ASSERT jumps to a fixed _test_next label. */
static int test_verdict_json_zero_failures(void)
{
    int failures = 0;
    struct test_verdict_doc doc = verdict_doc_base();
    TEST("test verdict json: zero failures, null lane, empty list") {
        char out[1024];
        ASSERT(test_verdict_json_format(out, sizeof(out), &doc) > 0);
        ASSERT_STR_EQ(out,
            "{\"schema\":\"zcl.test_verdict.v1\",\"mode\":\"cold\","
            "\"groups_total\":3,\"groups_ran\":3,\"groups_cached\":0,"
            "\"self_skips\":0,\"groups_failed\":0,\"failed_groups\":[],"
            "\"failed_groups_truncated\":false,\"toolkey\":\"abc123\","
            "\"devbuild_lane\":null,\"ended_unix\":1234}\n");
        PASS();
    } _test_next:;
    return failures;
}

static int test_verdict_json_two_failures(void)
{
    int failures = 0;
    struct test_verdict_doc doc = verdict_doc_base();
    TEST("test verdict json: two failures and a lane name") {
        const char *names[] = { "alpha", "beta" };
        struct test_verdict_doc two = doc;
        two.groups_failed = 2;
        two.self_skips = 1;
        two.failed_names = names;
        two.failed_names_count = 2;
        two.devbuild_lane = "z23-lane-a";
        char out[1024];
        ASSERT(test_verdict_json_format(out, sizeof(out), &two) > 0);
        ASSERT_STR_EQ(out,
            "{\"schema\":\"zcl.test_verdict.v1\",\"mode\":\"cold\","
            "\"groups_total\":3,\"groups_ran\":3,\"groups_cached\":0,"
            "\"self_skips\":1,\"groups_failed\":2,\"failed_groups\":[\"alpha\",\"beta\"],"
            "\"failed_groups_truncated\":false,\"toolkey\":\"abc123\","
            "\"devbuild_lane\":\"z23-lane-a\",\"ended_unix\":1234}\n");
        PASS();
    } _test_next:;
    return failures;
}

static int test_verdict_json_over_cap(void)
{
    int failures = 0;
    struct test_verdict_doc doc = verdict_doc_base();
    TEST("test verdict json: 70 failures keep 64 names and set truncated") {
        char names_buf[70][8];
        const char *names[70];
        for (size_t i = 0; i < 70; i++) {
            (void)snprintf(names_buf[i], sizeof(names_buf[i]), "g%02zu", i);
            names[i] = names_buf[i];
        }
        struct test_verdict_doc many = doc;
        many.groups_failed = 70;
        many.failed_names = names;
        many.failed_names_count = 70;
        static char out[8192];
        ASSERT(test_verdict_json_format(out, sizeof(out), &many) > 0);
        ASSERT(strstr(out, "\"groups_failed\":70,") != NULL);
        ASSERT(strstr(out, "\"g00\",\"g01\"") != NULL);
        ASSERT(strstr(out, "\"g63\"],\"failed_groups_truncated\":true") != NULL);
        ASSERT(strstr(out, "\"g64\"") == NULL);
        ASSERT(strstr(out, "\"failed_groups_truncated\":false") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_verdict_json_quoted_name(void)
{
    int failures = 0;
    struct test_verdict_doc doc = verdict_doc_base();
    TEST("test verdict json: quote and backslash in a name are escaped") {
        const char *names[] = { "a\"b\\c" };
        struct test_verdict_doc quoted = doc;
        quoted.groups_ran = 2;
        quoted.groups_failed = 1;
        quoted.failed_names = names;
        quoted.failed_names_count = 1;
        char out[1024];
        ASSERT(test_verdict_json_format(out, sizeof(out), &quoted) > 0);
        ASSERT_STR_EQ(out,
            "{\"schema\":\"zcl.test_verdict.v1\",\"mode\":\"cold\","
            "\"groups_total\":3,\"groups_ran\":2,\"groups_cached\":0,"
            "\"self_skips\":0,\"groups_failed\":1,\"failed_groups\":[\"a\\\"b\\\\c\"],"
            "\"failed_groups_truncated\":false,\"toolkey\":\"abc123\","
            "\"devbuild_lane\":null,\"ended_unix\":1234}\n");
        char tiny[16];
        ASSERT(test_verdict_json_format(tiny, sizeof(tiny), &doc) == -1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_cleanup_path_namespaces(void)
{
    int failures = 0;
    TEST("cleanup refuses root and network namespaces without filesystem access") {
        const char *refused[] = {
            "\\\\server\\share", "\\\\server\\share\\", "//server/share",
            "\\\\?\\UNC\\server\\share", "\\\\?\\C:\\", "\\\\.\\device",
            "/\\server", "\\/server", "/", "C:", ".", "..",
            "owned/.", "owned/..", "owned/.///", "owned/../",
            "/owned/leaf/.", "/owned/leaf/..", "link/./", "C:/owned/.."
#if defined(_WIN32)
            , "owned\\.", "owned\\..\\", "C:.", "C:.."
#endif
        };
        char normalized[768];
        for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); ++i) {
            errno = 0;
            ASSERT(!test_cleanup_path(refused[i], normalized));
            ASSERT_EQ(errno, EINVAL);
        }
        ASSERT(test_cleanup_path("/owned/leaf/", normalized));
        ASSERT_STR_EQ(normalized, "/owned/leaf");
        ASSERT(test_cleanup_path("owned/leaf", normalized));
        ASSERT_STR_EQ(normalized, "owned/leaf");
        ASSERT(test_cleanup_path("C:/owned/leaf/", normalized));
        ASSERT_STR_EQ(normalized, "C:/owned/leaf");
        const char *allowed[] = {"owned/.hidden", "owned/name.", "owned/...", "C:leaf"
#if !defined(_WIN32)
            , "owned\\.", "owned:.."
#endif
        };
        for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; ++i) {
            ASSERT(test_cleanup_path(allowed[i], normalized));
            ASSERT_STR_EQ(normalized, allowed[i]);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* The existing recursive-runner tests enter this small real group body to
 * inspect its inherited environment without recursively running the suite. */
static bool g_tgs_state_probe;
void zcl_test_group_selector_state_probe(bool enabled)
{
    g_tgs_state_probe = enabled;
}

static bool tgs_native_state_matches(const char *state)
{
    char native[PATH_MAX], want[PATH_MAX];
    int n = snprintf(want, sizeof(want), "%s/z23/dev", state);
    if (n < 0 || (size_t)n >= sizeof(want) ||
        !platform_state_root(native, sizeof(native))) return false;
    for (char *p = native; *p; ++p) if (*p == '\\') *p = '/';
    for (char *p = want; *p; ++p) if (*p == '\\') *p = '/';
    return strcmp(native, want) == 0;
}

static bool tgs_under(const char *path, const char *parent, const char *leaf)
{
    char want[PATH_MAX];
    int n = snprintf(want, sizeof(want), "%s/%s", parent, leaf);
    return path && n > 0 && (size_t)n < sizeof(want) && strcmp(path, want) == 0;
}

/* ZCL_TEST_DISK_SCRATCH_ROOT, when exported, names the REAL disk-backed cache
 * dir: absolute, and never inside the private state dir the runner made. */
static bool tgs_scratch_root_is_real(const char *state)
{
    const char *root = getenv("ZCL_TEST_DISK_SCRATCH_ROOT");
    if (!root || !root[0]) return true;
    return root[0] == '/' && strncmp(root, state, strlen(state)) != 0;
}

/* The runner is started with a 70000-byte variable the proof key cannot
 * bind (see test_home_isolation.c); the group must not see it, nor any other
 * entry of that size. */
#define TGS_OVERSIZED_PROBE "ZCL_TEST_OVERSIZED_PROBE"

static bool tgs_environment_bounded(void)
{
    extern char **environ;
    if (getenv(TGS_OVERSIZED_PROBE)) return false;
    for (char **e = environ; e && *e; ++e)
        if (strnlen(*e, 32768) == 32768) return false;
    return true;
}

/* The CALLER's HOME is `expected` (empty when it ran with none): the runner
 * must hand the group a private replacement under the retained state dir and
 * remember the original canonical datadir for the storage writer guard. */
static bool tgs_home_contract(const char *state, const char *expected)
{
    const char *home = getenv("HOME");
    const char *canonical = getenv("ZCL_TEST_CANONICAL_DATADIR");
    const char *harness = getenv("ZCL_TEST_HARNESS");
    char want_canonical[PATH_MAX];
    GetDefaultDataDirUnder(expected, want_canonical, sizeof(want_canonical));
    return tgs_environment_bounded() && home && canonical && harness &&
           tgs_under(home, state, "home") && strcmp(home, expected) != 0 &&
           tgs_under(getenv("XDG_CONFIG_HOME"), home, ".config") &&
           tgs_under(getenv("XDG_CACHE_HOME"), home, ".cache") &&
           strcmp(canonical, want_canonical) == 0 &&
           strcmp(harness, "1") == 0 && getenv("ZCL_DATADIR") == NULL &&
           tgs_scratch_root_is_real(state);
}

#if !defined(_WIN32)
static bool tgs_marker_padding(FILE *fp, size_t n);

static bool tgs_marker_runner_pid(long base)
{
    struct stat st;
    if (lstat("marker-runner-pid", &st) == 0) {
        if (!S_ISREG(st.st_mode)) return false;
        FILE *fp = fopen("marker-runner-pid", "r");
        if (!fp) return false;
        long long pid = 0;
        long saved_base = 0;
        /* Preserve the first capture's base; a retry may have a different
         * header length and aligns its own capture independently. */
        bool ok = fscanf(fp, "%lld %ld", &pid, &saved_base) == 2 &&
                  pid == (long long)getppid() && saved_base > 0 && saved_base % 4096 == 0;
        if (fclose(fp) != 0) ok = false;
        return ok;
    }
    if (errno != ENOENT) return false;
    FILE *fp = fopen("marker-runner-pid", "wx");
    if (!fp) return false;
    bool ok = fprintf(fp, "%lld %ld", (long long)getppid(), base) > 0;
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static bool tgs_marker_probe_output(void)
{
    struct stat st;
    if (lstat("marker-lines-probe", &st) != 0) return errno == ENOENT;
    if (!S_ISREG(st.st_mode)) return false;
    FILE *fp = fopen("marker-lines-probe", "rb");
    if (!fp) return false;
    if (fflush(stdout) != 0) { fclose(fp); return false; }
    long position = ftell(stdout);
    if (position < 0) { fclose(fp); return false; }
    /* Include the runner's dynamic private-state diagnostic in the observed
     * offset. Start the fixture on a fresh, globally aligned capture block. */
    size_t padding = (4096 - ((size_t)position + 1) % 4096) % 4096;
    if (!tgs_marker_padding(stdout, padding) || fputc('\n', stdout) == EOF ||
        !tgs_marker_runner_pid(position + (long)padding + 1)) {
        fclose(fp);
        return false;
    }
    char bytes[4096];
    size_t n;
    bool ok = true;
    while ((n = fread(bytes, 1, sizeof bytes, fp)) > 0) {
        if (fwrite(bytes, 1, n, stdout) != n) { ok = false; break; }
    }
    if (ferror(fp)) ok = false;
    if (fclose(fp) != 0) ok = false;
    return ok;
}
#endif

static int tgs_state_probe(void)
{
#if !defined(_WIN32)
    if (getenv("DEVBUILD_UNIT") || getenv("DEVBUILD_VERDICT_ROOT")) return 1;
#endif
    const char *state = getenv("XDG_STATE_HOME");
    const char *expected = getenv("ZCL_TEST_RUNNER_EXPECT_HOME");
    char path[PATH_MAX];
    if (!state || !expected || !tgs_home_contract(state, expected)) return 1;
    if (!tgs_native_state_matches(state)) return 1;
    int n = snprintf(path, sizeof(path), "%s/runner-probe", state);
    if (n < 0 || (size_t)n >= sizeof(path)) return 1;
    FILE *f = fopen(path, "wx");
    if (!f) return 1;
    bool ok = fputs("private state\n", f) >= 0;
    if (fclose(f) != 0) ok = false;
    printf("runner-state-probe: %s\n", ok ? "PASS" : "FAIL");
#if !defined(_WIN32)
    if (ok) ok = tgs_marker_probe_output();
#endif
    return ok ? 0 : 1;
}

#if !defined(_WIN32)
static bool tgs_marker_padding(FILE *fp, size_t n)
{
    char bytes[4096];
    memset(bytes, 'x', sizeof bytes);
    while (n) {
        size_t chunk = n < sizeof bytes ? n : sizeof bytes;
        if (fwrite(bytes, 1, chunk, fp) != chunk) return false;
        n -= chunk;
    }
    return true;
}

struct tgs_marker_boundary { long offset; size_t marker, split; };
static struct tgs_marker_boundary g_marker_boundaries[18];
static size_t g_marker_boundary_count;
static const char *const g_marker_sentinels[] = {"SKIP (", "UNOBSERVED ("};

static bool tgs_marker_aligned(FILE *fp, size_t marker, size_t split)
{
    long position = ftell(fp);
    if (position < 0 || g_marker_boundary_count >= 18) return false;
    size_t capture = (size_t)position;
    size_t padding = (4096 - (capture + split) % 4096) % 4096;
    if (!tgs_marker_padding(fp, padding)) return false;
    g_marker_boundaries[g_marker_boundary_count++] =
        (struct tgs_marker_boundary){(long)(capture + padding), marker, split};
    return fprintf(fp, "%saligned)\n", g_marker_sentinels[marker]) >= 0;
}

static bool tgs_marker_fixture(const char *path)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    bool ok = true;
    g_marker_boundary_count = 0;
    const char *const *markers = g_marker_sentinels;
    for (size_t m = 0; m < 2; m++) {
        for (size_t split = 0; split < strlen(markers[m]); split++)
            ok = ok && tgs_marker_padding(fp, 4095 - split) &&
                 fprintf(fp, "%ssplit)\n", markers[m]) >= 0;
        for (size_t split = 0; split < strlen(markers[m]); split++)
            ok = ok && tgs_marker_aligned(fp, m, split);
        ok = ok && fprintf(fp, "%sfirst)", markers[m]) >= 0 &&
             tgs_marker_padding(fp, 8192) && fprintf(fp, "%ssecond)\n", markers[m]) >= 0;
    }
    ok = ok && fputs("SKIP \n(not a marker)\nUNOBSERVED \n(not a marker)\nSKIP (EOF)", fp) >= 0;
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static bool tgs_marker_timing(void)
{
    struct json_value timing = {0};
    if (!selector_timing_read(&timing)) return false;
    const struct json_value *rows = json_get(&timing, "groups");
    bool ok = json_size(rows) == 2;
    const struct json_value *row = NULL;
    for (size_t i = 0; i < json_size(rows); i++) {
        const struct json_value *candidate = json_at(rows, i);
        const char *name = json_get_str(json_get(candidate, "name"));
        if (name && strcmp(name, "test_test_group_selector") == 0) row = candidate;
    }
    ok = ok && row && json_get_int(json_get(row, "skip_markers")) == 14 &&
         json_get_int(json_get(row, "env_unobserved")) == 25 &&
         json_get_bool(json_get(row, "measured")) && selector_timing_zero(row, "rc");
    json_free(&timing);
    return ok;
}

static bool tgs_marker_capture_boundaries(FILE *fp, long base)
{
    char bytes[64];
    if (g_marker_boundary_count != 18 || base <= 0 || base % 4096 != 0) return false;
    for (size_t i = 0; i < g_marker_boundary_count; i++) {
        const struct tgs_marker_boundary *b = &g_marker_boundaries[i];
        const char *sentinel = g_marker_sentinels[b->marker];
        size_t len = strlen(sentinel);
        if (((size_t)b->offset + b->split) % 4096 != 0) return false;
        if (b->split && (size_t)b->offset / 4096 == ((size_t)b->offset + len - 1) / 4096)
            return false;
        if (fseek(fp, base + b->offset, SEEK_SET) != 0 || fread(bytes, 1, len, fp) != len ||
            memcmp(bytes, sentinel, len) != 0) return false;
    }
    return !ferror(fp);
}

static bool tgs_marker_capture_eof(const char *root)
{
    char path[PATH_MAX + 128];
    int n = snprintf(path, sizeof path, "%s/marker-runner-pid", root);
    if (n < 0 || (size_t)n >= sizeof path) return false;
    FILE *fp = fopen(path, "r");
    if (!fp) return false;
    long long pid = 0;
    long base = 0;
    bool ok = fscanf(fp, "%lld %ld", &pid, &base) == 2 && pid > 0;
    if (fclose(fp) != 0) ok = false;
    if (!ok) return false;
    /* The runner retains the deterministic first attempt for an UNOBSERVED
     * retry; its successful final capture is retired after accounting. */
    n = snprintf(path, sizeof path, "%s/test-tmp/test_parallel_%lld_%zu.log.first",
                 root, pid, tgs_catalog_index("test_test_group_selector"));
    if (n < 0 || (size_t)n >= sizeof path) return false;
    fp = fopen(path, "rb");
    if (!fp) return false;
    ok = tgs_marker_capture_boundaries(fp, base) &&
         fseek(fp, -1, SEEK_END) == 0 && fgetc(fp) == ')';
    if (fclose(fp) != 0) ok = false;
    if (ok) fprintf(stderr, "marker-boundaries: aligned=18 straddles=16 EOF verified\n");
    return ok;
}

static bool tgs_marker_prepare(const char *root)
{
    char path[PATH_MAX + 32];
    int n = snprintf(path, sizeof path, "%s/home", root);
    if (n < 0 || (size_t)n >= sizeof path || mkdir(path, 0700) != 0) return false;
    n = snprintf(path, sizeof path, "%s/caller-state", root);
    if (n < 0 || (size_t)n >= sizeof path || mkdir(path, 0700) != 0) return false;
    n = snprintf(path, sizeof path, "%s/last-run.json", g_tgs_timing_dir);
    if (n < 0 || (size_t)n >= sizeof path) return false;
    return unlink(path) == 0 || errno == ENOENT;
}

static bool tgs_marker_env(char *out, size_t cap, const char *key,
                           const char *root, const char *suffix)
{
    int n = snprintf(out, cap, "%s=%s/%s", key, root, suffix);
    return n > 0 && (size_t)n < cap;
}

static int tgs_marker_launch(const char *root, const char *exe, char *out, size_t cap)
{
    char home[PATH_MAX + 16], expected[PATH_MAX + 40], state[PATH_MAX + 40];
    const char *env = tgs_fixture_executable("/usr/bin/env", "/bin/env");
    if (!env || !tgs_marker_prepare(root)) return -1;
    if (!tgs_marker_env(home, sizeof home, "HOME", root, "home") ||
        !tgs_marker_env(expected, sizeof expected, "ZCL_TEST_RUNNER_EXPECT_HOME", root, "home") ||
        !tgs_marker_env(state, sizeof state, "ZCL_STATE_ROOT", root, "caller-state")) return -1;
    const char *args[] = {env, "-u", "ZCL_TEST_REAL_HOME", "-u", "ZCL_TEST_CANONICAL_DATADIR",
        "-u", "XDG_STATE_HOME", home, expected, state, exe, "--jobs=2", "--verbose",
        "--no-cache", "--state-isolation-probe",
        "--exact=test_test_group_selector,test_hex_codec", NULL};
    bool timed_out = false;
    int rc = zcl_spawn_capture_merged_in_dir_observed(args, root, out, cap, 60000, &timed_out);
    return timed_out ? -1 : rc;
}

static int test_runner_marker_lines(void)
{
    int failures = 0;
    char root[PATH_MAX] = {0};
    bool created = test_mkdtemp(root, sizeof root, "tgs_marker_lines") != NULL;
    TEST("runner: marker counts follow logical lines across read boundaries") {
        static char out[512 * 1024];
        char exe[PATH_MAX], path[PATH_MAX + 32];
        ASSERT(created);
        ASSERT(os_proc_exe_path(exe, sizeof exe));
        int n = snprintf(path, sizeof path, "%s/marker-lines-probe", root);
        ASSERT(n > 0 && (size_t)n < sizeof path);
        ASSERT(tgs_marker_fixture(path));
        ASSERT(tgs_marker_launch(root, exe, out, sizeof out) == 0);
        ASSERT(strstr(out, "self_skips=1 env_unobserved=1") != NULL);
        ASSERT(tgs_marker_capture_eof(root));
        ASSERT(tgs_marker_timing());
        PASS();
    } _test_next:;
    if (created && test_rm_rf_recursive(root) != 0) failures++;
    return failures;
}
#endif

static bool tgs_retry_first_retained(const char *root, const char *out)
{
    const char *at = strstr(out, "first_log=");
    char relative[256], path[PATH_MAX + 256], text[8192];
    if (!at || sscanf(at, "first_log=%255s", relative) != 1) return false;
    int n = snprintf(path, sizeof(path), "%s/%s", root, relative);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    FILE *f = fopen(path, "r");
    if (!f) return false;
    size_t used = fread(text, 1, sizeof(text) - 1, f);
    bool ok = !ferror(f);
    if (fclose(f) != 0) ok = false;
    text[used] = 0;
    return ok && strstr(text, "RETRY-EVIDENCE-FIRST") != NULL;
}

static bool tgs_pooled_provisional(const char *out, bool expected)
{
    const char *marker = strstr(out, "test_parallel: provisional pooled failure group=test_hex_codec outcome=exit code=1 elapsed=");
    if (!expected) return marker == NULL;
    const char *done = strstr(out, "test_parallel: general phase done");
    const char *retry = strstr(out, "[rerun-alone]");
    return marker && done && retry && marker < done && done < retry &&
           !strstr(marker + 1, "test_parallel: provisional pooled failure ");
}

static bool tgs_interval_exit_zero(const char *out)
{
    const char *line = strstr(out, "attempt_interval group=test_hex_codec phase=general attempt=1 ");
    const char *end = line ? strchr(line, '\n') : NULL;
    const char *exit_zero = line ? strstr(line, "exit_code=0 signal=0") : NULL;
    return end && exit_zero && exit_zero < end;
}

static int tgs_retry_assertions(const char *out, int rc, unsigned count,
                                bool read_ok, bool rename_failure, bool retained, bool pooled_failure)
{
    int failures = 0;
    TEST("runner: both retry captures remain observable") {
        ASSERT_EQ(rc, 1);
        ASSERT(read_ok);
        ASSERT_EQ(count, 2u);
        ASSERT(strstr(out, "RETRY-EVIDENCE-RETRY") != NULL);
        ASSERT(strstr(out, "RETRY-EVIDENCE-FIRST") != NULL);
        ASSERT(strstr(out, rename_failure ? "RETRY-FIRST-PRESERVE-FAILED"
                                         : "RETRY-FIRST-PRESERVED") != NULL);
        ASSERT(rename_failure || retained);
        ASSERT(tgs_pooled_provisional(out, pooled_failure));
        ASSERT(strstr(out, "attempt_interval group=test_hex_codec phase=general attempt=1 ") != NULL);
        ASSERT(strstr(out, "attempt_interval group=test_hex_codec phase=retry attempt=2 ") != NULL);
        ASSERT(tgs_interval_cpu(out, "attempt_interval group=test_hex_codec phase=general attempt=1 "));
        ASSERT(tgs_interval_cpu(out, "attempt_interval group=test_hex_codec phase=retry attempt=2 "));
        ASSERT(pooled_failure || tgs_interval_exit_zero(out));
        ASSERT(strstr(out, "SUITE VERDICT mode=cold") != NULL);
        ASSERT(strstr(out, "groups_failed=0") != NULL);
        ASSERT(strstr(out, pooled_failure ? "LOAD-FLAKY test_hex_codec first=FAIL alone=PASS"
                                          : "LOAD-UNOBSERVED test_hex_codec first=UNOBSERVED alone=OBSERVED") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int tgs_retry_case(const char *mode, bool rename_failure)
{
    int failures = 0;
    TEST("runner: retry retains both attempt diagnostics") {
        static char out[1024 * 1024];
        char root[PATH_MAX], exe[PATH_MAX], command[3 * PATH_MAX];
        char count_path[PATH_MAX + 32];
        test_make_tmpdir(root, sizeof(root), "tgs_retry", "evidence");
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
#if !defined(_WIN32)
        const char *mask = "umask 002 && ";
#else
        const char *mask = "";
#endif
        int n = snprintf(command, sizeof(command),
            "%scd '%s' && '%s' --jobs=2 --no-cache "
            "%s --exact=test_hex_codec,test_codec_cursor 2>&1", mask, root, exe, mode);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        int rc = capture_command(command, out, sizeof(out));
        ASSERT(tgs_retry_timing());
#if !defined(_WIN32)
        /* Proof diagnostics must remain private even on a shared host. */
        struct stat timing_stat;
        n = snprintf(count_path, sizeof(count_path), "%s/last-run.json", g_tgs_timing_dir);
        ASSERT(n > 0 && (size_t)n < sizeof(count_path));
        ASSERT(lstat(count_path, &timing_stat) == 0);
        ASSERT(S_ISREG(timing_stat.st_mode));
        ASSERT_EQ(timing_stat.st_mode & 0777, 0600);
#endif
        n = snprintf(count_path, sizeof(count_path), "%s/retry-evidence-count", root);
        ASSERT(n > 0 && (size_t)n < sizeof(count_path));
        FILE *f = fopen(count_path, "r");
        unsigned count = 0;
        bool read_ok = f && fscanf(f, "%u", &count) == 1;
        if (f && fclose(f) != 0) read_ok = false;
        bool retained = tgs_retry_first_retained(root, out);
#if !defined(_WIN32)
        char attempt[PATH_MAX] = {0};
        bool copied = proof_retry_fixture_capture(root, out, attempt, sizeof(attempt), rename_failure);
        ASSERT(copied);
#endif
        ASSERT(test_rm_rf_recursive(root) == 0);
#if !defined(_WIN32)
        ASSERT(proof_retry_fixture_check(attempt, rename_failure));
        ASSERT(test_rm_rf_recursive(attempt) == 0);
#endif
        failures += tgs_retry_assertions(out, rc, count, read_ok, rename_failure, retained,
                                         strcmp(mode, "--retry-evidence-unobserved") != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int tgs_single_admitted_case(const char *mode, bool unobserved)
{
    int failures = 0;
    TEST("runner: one admitted group keeps its first result without retry") {
        static char out[1024 * 1024];
        char root[PATH_MAX], exe[PATH_MAX], command[3 * PATH_MAX];
        char count_path[PATH_MAX + 32];
        test_make_tmpdir(root, sizeof(root), "tgs_single", "evidence");
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        int n = snprintf(command, sizeof(command),
            "cd '%s' && '%s' --jobs=2 --no-cache %s --exact=test_hex_codec 2>&1",
            root, exe, mode);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        int rc = capture_command(command, out, sizeof(out));
        ASSERT_EQ(rc, 1);
        n = snprintf(count_path, sizeof(count_path), "%s/retry-evidence-count", root);
        ASSERT(n > 0 && (size_t)n < sizeof(count_path));
        FILE *f = fopen(count_path, "r");
        unsigned count = 0;
        bool read_ok = f && fscanf(f, "%u", &count) == 1;
        if (f && fclose(f) != 0) read_ok = false;
        ASSERT(read_ok);
        ASSERT_EQ(count, 1u);
        ASSERT(strstr(out, "RETRY-EVIDENCE-FIRST") != NULL);
        ASSERT(strstr(out, "[rerun-alone]") == NULL);
        ASSERT(strstr(out, "LOAD-FLAKY") == NULL);
        ASSERT(strstr(out, unobserved ? "groups_failed=0" : "groups_failed=1") != NULL);
        if (unobserved) ASSERT(strstr(out, "env_unobserved=1") != NULL);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_runner_retry_evidence(void)
{
    return tgs_single_admitted_case("--retry-evidence-probe", false) +
           tgs_single_admitted_case("--retry-evidence-unobserved", true) +
           (proof_retry_fixture_edges() ? 0 : 1) + tgs_retry_case("--retry-evidence-probe", false) +
           tgs_retry_case("--retry-evidence-unobserved", false) +
           tgs_retry_case("--retry-evidence-rename-failure", true);
}

#if !defined(_WIN32)
static int tgs_signal_run(const char *root, const char *exe,
                          const char *const *options, char *out, size_t cap)
{
    if (cap) out[0] = '\0';
    const char *argv[20] = {"/bin/sh", "-c",
        "ulimit -c 0 || exit 125; ZCL_TEST_CACHE=1; ZCL_TESTCACHE_STORE_ROOT=\"$1/cache\"; "
        "ZCL_TEST_TIMING_DIR=\"$1/timing\"; ZCL_DEV_OBSERVATION_STORE=\"$1/observations\"; "
        "export ZCL_TEST_CACHE ZCL_TESTCACHE_STORE_ROOT ZCL_TEST_TIMING_DIR ZCL_DEV_OBSERVATION_STORE; "
        "shift; exec \"$@\"", "tgs-signal", root, exe};
    size_t n = 6;
    for (size_t i = 0; options[i]; ++i) {
        if (n + 1 >= sizeof argv / sizeof argv[0]) return -1;
        argv[n++] = options[i];
    }
    argv[n] = NULL;
    bool timed_out = false;
    int rc = zcl_spawn_capture_merged_in_dir_observed(argv, root, out, cap, 60000, &timed_out);
    return timed_out ? -1 : rc;
}

#if defined(__linux__)
static bool tgs_signal_no_artifacts(const char *root)
{
    const char *const names[] = {"cache", "timing", "observations", "build/test-verdict.json"};
    char path[PATH_MAX + 64];
    for (size_t i = 0; i < sizeof names / sizeof names[0]; ++i) {
        int n = snprintf(path, sizeof path, "%s/%s", root, names[i]);
        if (n < 0 || (size_t)n >= sizeof path || access(path, F_OK) == 0 || errno != ENOENT)
            return false;
    }
    return true;
}

static bool tgs_signal_refusals(const char *root, const char *exe)
{
    static const char *const cases[][8] = {
        {"--retry-evidence-signal", "--no-cache", "--exact=test_hex_codec", NULL},
        {"--retry-evidence-signal", "--diagnostic-once", "--exact=test_hex_codec", NULL},
        {"--retry-evidence-signal", "--diagnostic-once", "--no-cache", NULL},
        {"--retry-evidence-signal", "--diagnostic-once", "--no-cache", "--exact=test_codec_cursor", NULL},
        {"--retry-evidence-signal", "--diagnostic-once", "--no-cache", "--exact=test_hex_codec,test_codec_cursor", NULL},
        {"--retry-evidence-signal", "--diagnostic-once", "--no-cache", "--exact=test_hex_codec", "--cache", NULL},
        {"--retry-evidence-signal", "--diagnostic-once", "--no-cache", "--exact=test_hex_codec", "--cache-probe-only", NULL},
        {"--retry-evidence-signal", "--diagnostic-once", "--no-cache", "--exact=test_hex_codec", "--selection-only", NULL},
        {"--retry-evidence-signal", "--diagnostic-once", "--no-cache", "--exact=test_hex_codec", "--list", NULL},
        {"--retry-evidence-signal", "--diagnostic-once", "--no-cache", "--exact=test_hex_codec", "--emit-observations", NULL},
        {"--retry-evidence-signal", "--diagnostic-once", "--no-cache", "--exact=test_hex_codec", "--activate-proof-contracts", NULL},
        {"--retry-evidence-signal", "--retry-evidence-probe", "--diagnostic-once", "--no-cache", "--exact=test_hex_codec", NULL},
        {"--retry-evidence-signal", "--retry-evidence-signal", "--diagnostic-once", "--no-cache", "--exact=test_hex_codec", NULL},
    };
    char out[8192];
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        int rc = tgs_signal_run(root, exe, cases[i], out, sizeof out);
        if (rc != 2 || strstr(out, "[fatal-signal]")) {
            fprintf(stderr, "signal probe admission case=%zu rc=%d output=%s\n", i, rc, out);
            return false;
        }
    }
    return true;
}
#endif

static int test_runner_signal_diagnostic(void)
{
    int failures = 0;
    char root[PATH_MAX] = {0}, exe[PATH_MAX], out[65536];
    bool made = test_mkdtemp(root, sizeof root, "tgs_signal") != NULL;
    TEST("runner: crash diagnostics preserve fatal signal evidence without acceptance") {
        ASSERT(made && os_proc_exe_path(exe, sizeof exe));
        const char *args[] = {"--diagnostic-once", "--no-cache", "--retry-evidence-signal",
                              "--exact=test_hex_codec", NULL};
        int rc = tgs_signal_run(root, exe, args, out, sizeof out);
#if defined(__linux__)
        if (rc != 3 || !strstr(out, "runner_signal_probe_frame"))
            fprintf(stderr, "signal probe rc=%d output:\n%s\n", rc, out);
        ASSERT_EQ(rc, 3);
        ASSERT(strstr(out, "test_hex_codec (SIGNALED") != NULL);
        ASSERT(strstr(out, "CRASH-PROBE-PARENT group=test_hex_codec signaled=1 signal=6") != NULL);
        ASSERT(strstr(out, "test_parallel: provisional pooled failure group=test_hex_codec outcome=signal code=6 elapsed=") != NULL);
        ASSERT(strstr(out, "[fatal-signal] sig=6") != NULL);
        ASSERT(strstr(out, "runner_signal_probe_frame") != NULL);
        ASSERT(strstr(out, "[fatal-signal] end") != NULL);
        ASSERT(strstr(out, "DIAGNOSTIC ONLY: group=test_hex_codec failed=1") != NULL);
        ASSERT(strstr(out, "SUITE VERDICT") == NULL);
        ASSERT(strstr(out, "zcl.test_phase_receipt.v1") == NULL);
        ASSERT(strstr(out, "[rerun-alone]") == NULL);
        ASSERT(tgs_signal_no_artifacts(root));
        ASSERT(tgs_signal_refusals(root, exe));
        ASSERT(tgs_signal_no_artifacts(root));
#else
        ASSERT_EQ(rc, 2);
        ASSERT(strstr(out, "[fatal-signal]") == NULL);
#endif
        PASS();
    } _test_next:;
    if (made && test_rm_rf_recursive(root) != 0) failures++;
    return failures;
}
#endif

static int test_runner_diagnostic_once(void)
{
    int failures = 0;
    TEST("runner: diagnostic once cannot produce acceptance and does not retry") {
        static char out[1024 * 1024];
        char root[PATH_MAX], exe[PATH_MAX], command[8 * PATH_MAX], count_path[PATH_MAX + 32];
        test_make_tmpdir(root, sizeof(root), "tgs_diagnostic", "once");
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        int n = snprintf(command, sizeof(command),
            "cd '%s' && '%s' --diagnostic-once --no-cache --retry-evidence-probe --exact=test_hex_codec 2>&1", root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 3);
        ASSERT(strstr(out, "DIAGNOSTIC") != NULL);
        ASSERT(strstr(out, "RETRY-EVIDENCE-FIRST") != NULL);
        ASSERT(strstr(out, "SUITE VERDICT") == NULL);
        ASSERT(strstr(out, "zcl.test_phase_receipt.v1") == NULL);
        ASSERT(strstr(out, "[rerun-alone]") == NULL);
        (void)snprintf(count_path, sizeof(count_path), "%s/retry-evidence-count", root);
        FILE *f = fopen(count_path, "r");
        unsigned count = 0;
        ASSERT(f && fscanf(f, "%u", &count) == 1);
        ASSERT_EQ(fclose(f), 0);
        ASSERT_EQ(count, 1u);
        n = snprintf(command, sizeof(command),
            "cd '%s' && ZCL_TEST_CACHE=1 ZCL_TESTCACHE_STORE_ROOT='%s/cache' ZCL_TEST_TIMING_DIR='%s/timing' ZCL_DEV_OBSERVATION_STORE='%s/observations' '%s' --diagnostic-once --exact=test_hex_codec 2>&1", root, root, root, root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 3);
        ASSERT(strstr(out, "DIAGNOSTIC ONLY: group=test_hex_codec failed=0") != NULL);
        ASSERT(strstr(out, "SUITE VERDICT") == NULL);
        ASSERT(strstr(out, "zcl.test_phase_receipt.v1") == NULL);
        const char *absent[] = {"cache", "timing", "observations", "build/test-verdict.json"};
        for (size_t i = 0; i < sizeof(absent) / sizeof(absent[0]); i++) {
            (void)snprintf(count_path, sizeof(count_path), "%s/%s", root, absent[i]);
            ASSERT(access(count_path, F_OK) != 0);
        }
        n = snprintf(command, sizeof(command),
            "cd '%s' && '%s' --diagnostic-once --activate-proof-contracts --exact=test_hex_codec 2>&1", root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 2);
        n = snprintf(command, sizeof(command),
            "cd '%s' && '%s' --diagnostic-once --metaverse-agent-confined --exact=test_hex_codec 2>&1", root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 2);
        n = snprintf(command, sizeof(command),
            "cd '%s' && '%s' --diagnostic-once --exact=test_hex_codec,test_codec_cursor 2>&1", root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 2);
        n = snprintf(command, sizeof(command),
            "cd '%s' && '%s' --diagnostic-once --cache --exact=test_hex_codec 2>&1", root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 2);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool tgs_case_lines_match(const char *baseline, const char *filtered)
{
    unsigned count = 0;
    const char *p = baseline;
    while ((p = strstr(p, "zcl_hex_")) != NULL) {
        const char *end = strstr(p, "... OK\n");
        if (!end || end - p > 250 || strchr(p, '\n') < end) return false;
        char line[320];
        int n = snprintf(line, sizeof line, "%.*s... %s\n", (int)(end - p), p,
                         strstr(p, "NUL-terminates") &&
                         strstr(p, "NUL-terminates") < end ? "OK" : "SKIP (case filter)");
        if (n < 0 || (size_t)n >= sizeof line || !strstr(filtered, line)) return false;
        count++;
        p = end + 7;
    }
    return count == 25;
}

static int test_runner_case_filter(void)
{
    int failures = 0;
    TEST("runner: case-filter diagnostic selects exactly one without evidence") {
        static char out[1024 * 1024], baseline[1024 * 1024];
        char root[PATH_MAX], exe[PATH_MAX], command[8 * PATH_MAX], path[PATH_MAX + 64];
        test_make_tmpdir(root, sizeof root, "tgs_case", "filter");
        ASSERT(os_proc_exe_path(exe, sizeof exe));
        int n = snprintf(command, sizeof command,
            "cd '%s' && env -u ZCL_TEST_CASE '%s' --diagnostic-once --exact=test_hex_codec 2>&1", root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, baseline, sizeof baseline), 3);
        n = snprintf(command, sizeof command,
            "cd '%s' && ZCL_TEST_CACHE=1 ZCL_TESTCACHE_STORE_ROOT='%s/cache' ZCL_TEST_TIMING_DIR='%s/timing' ZCL_DEV_OBSERVATION_STORE='%s/observations' env -u ZCL_TEST_CASE '%s' --diagnostic-once --no-cache --exact=test_hex_codec '--case=NUL-terminates' 2>&1",
            root, root, root, root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 3);
        ASSERT(tgs_case_lines_match(baseline, out));
        const char *summary = "case filter: \"NUL-terminates\" ran=1 skipped=24; group tallies include skipped cases\n";
        const char *at = strstr(out, summary);
        ASSERT(at != NULL);
        ASSERT(strstr(at + strlen(summary), summary) == NULL);
        ASSERT(strstr(out, "DIAGNOSTIC ONLY: group=test_hex_codec case=NUL-terminates failed=0 ran=1 skipped=24; not acceptance evidence\n") != NULL);
        ASSERT(strstr(out, "SUITE VERDICT") == NULL);
        /* The writer cases need no server binary in the isolated checkout.
         * A case name printed by an unconditional fixture is not a match. */
        n = snprintf(command, sizeof command,
            "cd '%s' && env -u ZCL_TEST_CASE '%s' --diagnostic-once --exact=test_mcp_telemetry '--case=each handled request appends' 2>&1",
            root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 3);
        ASSERT(strstr(out, "each handled request appends one JSON object with its fields in order... OK") != NULL);
        ASSERT(strstr(out, "the tally folds a fixture day into exact counts and percentiles... SKIP (case filter)") != NULL);
        ASSERT(strstr(out, "case=each handled request appends failed=0 ran=1 skipped=") != NULL);
        ASSERT(strstr(out, "SUITE VERDICT") == NULL);
        n = snprintf(command, sizeof command,
            "cd '%s' && env -u ZCL_TEST_CASE '%s' --diagnostic-once --exact=test_mcp_telemetry '--case=refuses a bad window' 2>&1",
            root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 3);
        ASSERT(strstr(out, "case=refuses a bad window failed=0 ran=1 skipped=") != NULL);
        ASSERT(strstr(out, "SUITE VERDICT") == NULL);
        const char *absent[] = {"cache", "timing", "observations", "build/test-verdict.json"};
        for (size_t i = 0; i < sizeof absent / sizeof absent[0]; i++) {
            (void)snprintf(path, sizeof path, "%s/%s", root, absent[i]);
            ASSERT(access(path, F_OK) != 0);
        }
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_runner_case_refusals(void)
{
    int failures = 0;
    TEST("runner: case-filter refuses acceptance and invalid text") {
        char exe[PATH_MAX], command[3 * PATH_MAX], out[65536], long_case[130];
        ASSERT(os_proc_exe_path(exe, sizeof exe));
        int n = snprintf(command, sizeof command, "env -u ZCL_TEST_CASE '%s' --exact=test_hex_codec '--case=NUL-terminates' 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 2);
        n = snprintf(command, sizeof command, "ZCL_TEST_CASE=NUL-terminates '%s' --exact=test_hex_codec 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 2);
        ASSERT(strstr(out, "zcl_hex_encode:") == NULL);
        ASSERT(strstr(out, "SUITE VERDICT") == NULL);
        memset(long_case, 'x', 129);
        long_case[129] = 0;
        const char *bad[] = {"", long_case, "bad\ntext"};
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            n = snprintf(command, sizeof command, "env -u ZCL_TEST_CASE '%s' --diagnostic-once --exact=test_hex_codec '--case=%s' 2>&1", exe, bad[i]);
            ASSERT(n > 0 && (size_t)n < sizeof command);
            ASSERT_EQ(capture_command(command, out, sizeof out), 2);
        }
        n = snprintf(command, sizeof command, "env -u ZCL_TEST_CASE '%s' --diagnostic-once --exact=test_hex_codec '--case=no-such-case-text-1129' 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 3);
        ASSERT(strstr(out, "case filter: \"no-such-case-text-1129\" ran=0 skipped=25; no case matched; group tallies include skipped cases\n") != NULL);
        ASSERT(strstr(out, "DIAGNOSTIC ONLY: group=test_hex_codec case=no-such-case-text-1129 failed=0 ran=0 skipped=25; not acceptance evidence\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

#if defined(ZCL_TESTING) && !defined(_WIN32)
static int tgs_case_seam_child(void)
{
    int failures = 0;
    unsigned ran, skipped;
    test_case_filter_seam("match");
    if (test_case_begin("matching") != 1 || test_case_begin("other") != 0) return 1;
    test_case_counts(&ran, &skipped);
    if (ran != 1 || skipped != 1) return 2;
    test_case_filter_seam(NULL);
    if (test_case_begin("matching") != 1 || test_case_begin("other") != 1) return 3;
    test_case_counts(&ran, &skipped);
    if (ran != 2 || skipped != 0) return 4;
    test_case_filter_seam("not-selected");
    TEST("unreachable skipped body") {
        ASSERT(false);
        PASS();
    } _test_next:;
    test_case_counts(&ran, &skipped);
    test_case_summary();
    return failures || ran != 0 || skipped != 1;
}

static int test_runner_case_seam(void)
{
    int failures = 0;
    TEST("runner: case-filter seam counts and skipped body is unreachable") {
        int fds[2], status = 0;
        char out[4096];
        ASSERT(pipe(fds) == 0);
        fflush(stdout);
        pid_t pid = fork();
        ASSERT(pid >= 0);
        if (pid == 0) {
            close(fds[0]);
            if (dup2(fds[1], STDOUT_FILENO) < 0) _exit(10);
            close(fds[1]);
            if (unsetenv("ZCL_TEST_CASE") != 0) _exit(11);
            int rc = tgs_case_seam_child();
            fflush(stdout);
            _exit(rc);
        }
        close(fds[1]);
        size_t used = 0;
        ssize_t n;
        while (used < sizeof out - 1 &&
               (n = read(fds[0], out + used, sizeof out - 1 - used)) > 0)
            used += (size_t)n;
        out[used] = 0;
        close(fds[0]);
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        ASSERT(strstr(out, "unreachable skipped body... SKIP (case filter)") != NULL);
        ASSERT(strstr(out, "case filter: \"not-selected\" ran=0 skipped=1; no case matched; group tallies include skipped cases\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static unsigned g_tgs_name_calls;

static const char *tgs_evidence_name(void)
{
    g_tgs_name_calls++;
    test_note("case-filter name evaluation evidence");
    return "runner: case-filter computed name preserves evidence";
}

static int test_runner_case_name_order(void)
{
    int failures = 0;
    g_tgs_name_calls = 0;
    TEST(tgs_evidence_name()) {
        char evidence[512];
        (void)test_evidence_render(evidence, sizeof evidence, __FILE__, __LINE__);
        ASSERT_EQ(g_tgs_name_calls, 1u);
        ASSERT(strstr(evidence, "case-filter name evaluation evidence") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_runner_case_exit(void)
{
    int failures = 0;
    TEST("runner: case-filter normal exit reports once") {
        char exe[PATH_MAX], command[3 * PATH_MAX], out[65536];
        ASSERT(os_proc_exe_path(exe, sizeof exe));
        int n = snprintf(command, sizeof command,
            "env -u ZCL_TEST_CASE '%s' --diagnostic-once --exact=test_hex_codec --case-filter-exit-probe '--case=target' 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 3);
        const char *summary = "case filter: \"target\" ran=1 skipped=1; group tallies include skipped cases\n";
        const char *at = strstr(out, summary);
        ASSERT(at != NULL);
        ASSERT(strstr(at + strlen(summary), summary) == NULL);
        ASSERT(strstr(out, "DIAGNOSTIC ONLY: group=test_hex_codec case=target failed=1 ran=1 skipped=1; not acceptance evidence\n") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static bool tgs_case_inspection_only(const char *out)
{
    return !strstr(out, "zcl_hex_encode:") && !strstr(out, "SUITE VERDICT") &&
        !strstr(out, "ALL TESTS") && !strstr(out, "DIAGNOSTIC ONLY") &&
        !strstr(out, "case filter:") && !strstr(out, "test_parallel: attempt");
}

static int test_runner_case_inspection(void)
{
    int failures = 0;
    TEST("runner: case-filter diagnostic build-needs is inspection only") {
        char exe[PATH_MAX], command[3 * PATH_MAX], out[65536];
        ASSERT(os_proc_exe_path(exe, sizeof exe));
        int n = snprintf(command, sizeof command,
            "env -u ZCL_TEST_CASE '%s' --diagnostic-once --exact=test_hex_codec '--case=NUL-terminates' --list-build-needs 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 0);
        ASSERT(tgs_case_inspection_only(out));
        PASS();
    } _test_next:;
    return failures;
}

static int test_runner_case_env_inspection(void)
{
    int failures = 0;
    TEST("runner: case-filter inherited environment permits build-needs only") {
        char exe[PATH_MAX], command[3 * PATH_MAX], out[65536];
        ASSERT(os_proc_exe_path(exe, sizeof exe));
        int n = snprintf(command, sizeof command,
            "ZCL_TEST_CASE=NUL-terminates '%s' --exact=test_hex_codec --list-build-needs 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 0);
        ASSERT(tgs_case_inspection_only(out));
        PASS();
    } _test_next:;
    return failures;
}

static int test_runner_case_source_refusal(void)
{
    int failures = 0;
    TEST("runner: case-filter inherited environment refuses source-id") {
        char exe[PATH_MAX], command[3 * PATH_MAX], out[65536];
        ASSERT(os_proc_exe_path(exe, sizeof exe));
        int n = snprintf(command, sizeof command,
            "ZCL_TEST_CASE=NUL-terminates '%s' --source-id 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 2);
        ASSERT(strstr(out, "inherited case filter requires diagnostic mode") != NULL);
        ASSERT(tgs_case_inspection_only(out));
        n = snprintf(command, sizeof command,
            "ZCL_TEST_CASE=NUL-terminates '%s' --source-record 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 2);
        ASSERT(tgs_case_inspection_only(out));
        n = snprintf(command, sizeof command,
            "env -u ZCL_TEST_CASE '%s' --source-id 2>&1", exe);
        ASSERT(n > 0 && (size_t)n < sizeof command);
        ASSERT_EQ(capture_command(command, out, sizeof out), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_runner_retry_probe_bounds(void)
{
    int failures = 0;
    TEST("runner: synthetic retry fixture refuses qualifying modes") {
        char exe[PATH_MAX], command[3 * PATH_MAX], out[8192];
        const char *options[] = {
            "--exact=test_hex_codec",
            "--no-cache --exact=test_codec_cursor",
            "--no-cache --exact=test_hex_codec --list",
            "--no-cache --exact=test_hex_codec --cache-probe-only",
            "--no-cache --exact=test_hex_codec --cache"
        };
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
            int n = snprintf(command, sizeof(command),
                "'%s' --retry-evidence-probe %s 2>&1", exe, options[i]);
            ASSERT(n > 0 && (size_t)n < sizeof(command));
            ASSERT_EQ(capture_command(command, out, sizeof(out)), 2);
            ASSERT(strstr(out, "fixture requires --no-cache") != NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_runner_private_state(void)
{
    int failures = 0;
    TEST("runner: private attempt state replaces HOME and retains evidence") {
        static char out[1024 * 1024];
        char root[PATH_MAX], exe[PATH_MAX], command[8 * PATH_MAX];
        char home[PATH_MAX], caller_state[PATH_MAX];
        char first[PATH_MAX] = {0};
        test_make_tmpdir(root, sizeof(root), "tgs_state", "runner");
        int n = snprintf(home, sizeof(home), "%s/caller-home", root);
        ASSERT(n > 0 && (size_t)n < sizeof(home));
        ASSERT(mkdir(home, 0700) == 0);
        n = snprintf(caller_state, sizeof(caller_state), "%s/caller-state", root);
        ASSERT(n > 0 && (size_t)n < sizeof(caller_state));
        ASSERT(mkdir(caller_state, 0700) == 0);
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        ASSERT(strpbrk(root, "'\n\r") == NULL);
        ASSERT(strpbrk(exe, "'\n\r") == NULL);
        for (int attempt = 0; attempt < 3; ++attempt) {
            char home_env[PATH_MAX + 16];
            n = snprintf(home_env, sizeof(home_env),
                         attempt == 2 ? "%s" : "HOME='%s'",
                         attempt == 2 ? "" : home);
            ASSERT(n >= 0 && (size_t)n < sizeof(home_env));
            n = snprintf(command, sizeof(command),
                /* Retention under the caller's cwd is this case's subject: pin
                 * the nested runner to test-tmp. Left to inherit, it creates
                 * its own tmpfs root when the outer guard has dropped
                 * ZCL_TEST_TMPROOT, and removes it, evidence included, on a
                 * green exit. test_tmpfs_inherited_root covers the tmpfs path. */
                "cd '%s' && env -u ZCL_TEST_CANONICAL_DATADIR -u ZCL_TEST_REAL_HOME "
                "-u ZCL_TEST_TMPROOT -u ZCL_TEST_TMPFS_ACTIVE %s %s ZCL_TEST_TMPFS=0 %s='%s' "
                "DEVBUILD_UNIT=devbuild-123-456.scope DEVBUILD_VERDICT_ROOT='%s' "
                TGS_OVERSIZED_PROBE "=$(head -c 70000 /dev/zero | tr '\\0' x) ZCL_STATE_ROOT='%s' "
                "ZCL_TEST_RUNNER_EXPECT_HOME='%s' "
                "'%s' --jobs=2 --verbose --no-cache --state-isolation-probe "
                "--exact=test_test_group_selector,test_hex_codec 2>&1",
                root, attempt == 2 ? "-u XDG_STATE_HOME -u HOME" :
                attempt == 1 ? "-u XDG_STATE_HOME" : "",
                home_env,
                attempt == 0 ? "XDG_STATE_HOME" : "ZCL_TEST_CALLER_STATE",
                caller_state, caller_state, caller_state,
                attempt == 2 ? "" : home, exe);
            ASSERT(n > 0 && (size_t)n < sizeof(command));
            ASSERT(capture_command(command, out, sizeof(out)) == 0);
            ASSERT(strstr(out, "runner-state-probe: PASS") != NULL);
            const char *p = strstr(out,
                "attempt group=test_test_group_selector retained_state=");
            ASSERT(p != NULL);
            p = strstr(p, "retained_state=") + strlen("retained_state=");
            const char *end = strchr(p, '\n');
            ASSERT(end && (size_t)(end - p) < sizeof(first));
            char current[PATH_MAX] = {0};
            memcpy(current, p, (size_t)(end - p));
            ASSERT(platform_path_is_absolute(current));
            ASSERT(strstr(current, "runner-state-") != NULL);
            if (attempt == 0) snprintf(first, sizeof(first), "%s", current);
            else ASSERT(strcmp(first, current) != 0);
            const char *next = strstr(out,
                "attempt group=test_hex_codec retained_state=");
            ASSERT(next != NULL);
            next = strstr(next, "retained_state=") + strlen("retained_state=");
            ASSERT(strncmp(current, next, strlen(current)) != 0);
        }
        char probe[PATH_MAX];
        n = snprintf(probe, sizeof(probe), "%s/runner-probe", first);
        ASSERT(n > 0 && (size_t)n < sizeof(probe));
        FILE *retained = fopen(probe, "r");
        ASSERT(retained != NULL);
        ASSERT(fclose(retained) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Regression for the 2026-10-22 canonical-datadir write: a group that never
 * pinned its datadir resolved GetDataDir() to the REAL $HOME/.zclassic-c23
 * and a stage fault armed auto_reindex_request there. The runner now gives
 * every group a private HOME; this runs INSIDE that group environment. */
static int test_runner_group_home_is_private(void)
{
    int failures = 0;
    TEST("runner: group HOME is private and the default datadir lands in it") {
        const char *real_home_opt_in = getenv("ZCL_TEST_REAL_HOME");
        if (real_home_opt_in && strcmp(real_home_opt_in, "1") == 0) {
            printf("SKIP: ZCL_TEST_REAL_HOME=1 opted this runner out of HOME "
                   "isolation\n");
            PASS();
            goto _test_next;
        }
        ASSERT(zcl_test_home_is_private());
        const char *home = getenv("HOME");
        const char *canonical = getenv("ZCL_TEST_CANONICAL_DATADIR");
        ASSERT(home && home[0] && canonical && canonical[0]);
        ASSERT(getenv("ZCL_TEST_HARNESS") &&
               strcmp(getenv("ZCL_TEST_HARNESS"), "1") == 0);
        ASSERT(getenv("ZCL_DATADIR") == NULL);

        /* HOME differs from the real one: the canonical datadir (recorded
         * before HOME moved) is NOT under it. */
        char under_home[PATH_MAX];
        GetDefaultDataDirUnder(home, under_home, sizeof(under_home));
        ASSERT(strcmp(under_home, canonical) != 0);

#if defined(__APPLE__)
        /* Darwin's default datadir sits two levels under HOME, and the datadir
         * creator makes one level only; a real login HOME already has them. */
        {
            char lib[PATH_MAX];
            snprintf(lib, sizeof(lib), "%s/Library", home);
            ASSERT(mkdir(lib, 0700) == 0 || errno == EEXIST);
            snprintf(lib, sizeof(lib), "%s/Library/Application Support", home);
            ASSERT(mkdir(lib, 0700) == 0 || errno == EEXIST);
        }
#endif
        /* The un-pinned default datadir resolves under the private HOME. */
        char resolved[PATH_MAX];
        ASSERT(SetDataDir(""));
        ClearDataDirCache();
        GetDataDir(false, resolved, sizeof(resolved));
        ClearDataDirCache();
        ASSERT_STR_EQ(resolved, under_home);
        ASSERT(strcmp(resolved, canonical) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_runner_state_setup_refuses(void)
{
    int failures = 0;
    TEST("runner: unusable state parent refuses before the group runs") {
        static char out[1024 * 1024];
        char root[PATH_MAX], exe[PATH_MAX], path[PATH_MAX];
        char command[3 * PATH_MAX];
        test_make_tmpdir(root, sizeof(root), "tgs_state_bad", "runner");
        int n = snprintf(path, sizeof(path), "%s/test-tmp", root);
        ASSERT(n > 0 && (size_t)n < sizeof(path));
        FILE *f = fopen(path, "wx");
        ASSERT(f != NULL);
        ASSERT(fclose(f) == 0);
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        n = snprintf(command, sizeof(command),
            "cd '%s' && env -u ZCL_TEST_TMPROOT -u ZCL_TEST_TMPFS '%s' --jobs=1 --verbose --no-cache "
            "--exact=test_hex_codec 2>&1", root, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT(capture_command(command, out, sizeof(out)) != 0);
        ASSERT(strstr(out, "private state setup failed") != NULL);
        ASSERT(strstr(out, "private state retained=") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

#if defined(__linux__)
static int tgs_tmpfs_launch(const char *root, const char *exe, const char *mode,
                            const char *limit, bool fail, char *out, size_t cap)
{
    const char *env = tgs_fixture_executable("/usr/bin/env", "/bin/env");
    if (!env) return -1;
    const char *args[] = {env, "-u", "ZCL_TEST_TMPROOT", "-u", "ZCL_TEST_TMPFS_ACTIVE",
        mode, limit, exe, "--jobs=2", "--no-cache",
        fail ? "--retry-evidence-probe" : "--verbose", "--exact=test_hex_codec", NULL};
    bool timed_out = false;
    int rc = zcl_spawn_capture_merged_in_dir_observed(args, root, out, cap, 60000, &timed_out);
    return timed_out ? -1 : rc;
}

/* Entries under /dev/shm/z23-scratch named for the runner's cwd hash (the same
 * FNV-1a the runner uses), or -1 when the parent cannot be read. */
static int tgs_tmpfs_roots_for(const char *cwd)
{
    uint32_t hash = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)cwd; *p; ++p)
        hash = (hash ^ *p) * 16777619u;
    char prefix[16];
    snprintf(prefix, sizeof(prefix), "%08x.", hash);
    const char *parent = getenv("ZCL_TEST_TMPFS_PARENT");
    DIR *d = opendir(parent ? parent : "/dev/shm/z23-scratch");
    if (!d) return errno == ENOENT ? 0 : -1;
    int n = 0;
    for (struct dirent *e; (e = readdir(d)) != NULL; )
        if (strncmp(e->d_name, prefix, strlen(prefix)) == 0) n++;
    closedir(d);
    return n;
}

static int test_tmpfs_early_exit_removed(void)
{
    int failures = 0;
    TEST("runner: tmpfs root of an exit before any group runs is removed") {
        static char out[1024 * 1024];
        char root[PATH_MAX], exe[PATH_MAX], real[PATH_MAX];
        test_make_tmpdir(root, sizeof(root), "tgs_tmpfs", "early");
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        ASSERT(realpath(root, real) != NULL);
        const char *env = tgs_fixture_executable("/usr/bin/env", "/bin/env");
        ASSERT(env != NULL);
        const char *args[] = {env, "-u", "ZCL_TEST_TMPROOT", "-u", "ZCL_TEST_TMPFS_ACTIVE",
            "ZCL_TEST_TMPFS=1", "ZCL_TEST_TMPFS_MAX_MB=2048", exe, "--list", NULL};
        bool timed_out = false;
        int rc = zcl_spawn_capture_merged_in_dir_observed(args, root, out, sizeof(out),
                                                          60000, &timed_out);
        ASSERT(!timed_out && rc == 0);
        if (!strstr(out, "tmpfs unavailable or disabled")) {
            ASSERT(strstr(out, "test_parallel: retained tmpfs root=") == NULL);
            ASSERT(tgs_tmpfs_roots_for(real) == 0);
        }
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Entries of dir whose names start with prefix, or -1 when unreadable. */
static int tgs_count_prefixed(const char *dir, const char *prefix)
{
    DIR *d = opendir(dir);
    if (!d) return -1;
    int n = 0;
    for (struct dirent *e; (e = readdir(d)) != NULL; )
        if (strncmp(e->d_name, prefix, strlen(prefix)) == 0) n++;
    closedir(d);
    return n;
}

static bool tgs_bound_receipt_identity(const struct json_value *doc, const char *name, bool *failed)
{
    const char *unit = json_get_str(json_get(doc, "unit"));
    const char *suite = json_get_str(json_get(doc, "suite"));
    const struct json_value *count = json_get(doc, "groups_failed");
    if (!unit || strcmp(unit, "devbuild-123-456.scope") || !suite ||
        strlen(suite) != 32 || strncmp(suite, name, 32) || !count || count->type != JSON_INT) return false;
    *failed = json_get_int(count) != 0;
    return true;
}

static bool tgs_bound_receipt(const char *dir, const char *name, bool *failed)
{
    if (strlen(name) != 37 || strcmp(name + 32, ".json")) return false;
    char path[PATH_MAX], wire[1024];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    FILE *fp = fopen(path, "r"); if (!fp) return false;
    size_t len = fread(wire, 1, sizeof(wire), fp);
    bool ok = !ferror(fp) && feof(fp);
    if (fclose(fp) != 0) ok = false;
    struct json_value doc; json_init(&doc);
    if (ok) ok = json_read(&doc, wire, len);
    ok = ok && tgs_bound_receipt_identity(&doc, name, failed);
    json_free(&doc); return ok;
}

static bool tgs_bound_receipts(const char *dir)
{
    DIR *d = opendir(dir); if (!d) return false;
    bool ok = true; int count = 0, failures = 0; struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        bool failed = false;
        if (!tgs_bound_receipt(dir, e->d_name, &failed)) {
            fprintf(stderr, "bound verdict fixture: invalid receipt %.100s\n", e->d_name);
            ok = false; break;
        }
        count++; failures += failed;
    }
    if (closedir(d) != 0) ok = false;
    if (!ok || count != 2 || failures != 1)
        fprintf(stderr, "bound verdict fixture: dir=%s ok=%d receipts=%d failed=%d\n", dir, ok, count, failures);
    return ok && count == 2 && failures == 1;
}

static bool tgs_factory_observed(const char *root, const char *store)
{
    char ledger[PATH_MAX], row[3 * PATH_MAX];
    int n = snprintf(ledger, sizeof(ledger), "%s/jobs.jsonl", root);
    if (n <= 0 || (size_t)n >= sizeof(ledger)) return false;
    n = snprintf(row, sizeof(row),
        "{\"project\":\"z23\",\"cwd\":\"%s\",\"queued\":%lld,\"rc\":2,"
        "\"cmd\":\"make t-fast\",\"unit\":\"devbuild-123-456.scope\",\"verdict_root\":\"%s\"}\n",
        root, (long long)time(NULL), store);
    if (n <= 0 || (size_t)n >= sizeof(row) || !tgs_write_file(ledger, row)) return false;
    if (setenv("ZCL_DEV_FACTORY_JOBS", ledger, 1) || setenv("ZCL_DEV_FACTORY_VERDICTS", store, 1)) return false;
    struct json_value input; json_init(&input); json_set_object(&input);
    struct zcl_command_request req = {.input = &input,
        .spec = zcl_command_registry_find(zcl_command_catalog(), "dev.agent.factory", NULL)};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.dev_factory.v1");
    if (req.spec) zcl_native_handle_dev_factory(&req, &reply);
    const struct json_value *jobs = json_get(&reply.data, "jobs");
    const struct json_value *names = json_get(jobs, "failed_groups");
    const struct json_value *first = json_at(names, 0);
    const char *name = json_get_str(json_get(first, "group"));
    bool ok = req.spec && reply.status == ZCL_COMMAND_STATUS_PASSED &&
        json_get_int(json_get(jobs, "failed_runs_named")) == 1 && name && !strcmp(name, "test_hex_codec");
    zcl_command_reply_free(&reply); json_free(&input);
    (void)unsetenv("ZCL_DEV_FACTORY_JOBS"); (void)unsetenv("ZCL_DEV_FACTORY_VERDICTS");
    return ok;
}

static int tgs_durable_verdict(void)
{
    int failures = 0; char root[PATH_MAX] = {0};
    TEST("runner: bound suite receipts survive its generated cwd") {
        static char out[1024 * 1024];
        char gen[PATH_MAX], store[PATH_MAX], unitdir[PATH_MAX], exe[PATH_MAX], command[8 * PATH_MAX];
        test_make_tmpdir(root, sizeof(root), "tgs_verdict", "bound");
        ASSERT(snprintf(gen, sizeof(gen), "%s/generation", root) > 0 && mkdir(gen, 0700) == 0);
        ASSERT(snprintf(store, sizeof(store), "%s/ledger-sidecar", root) > 0 && mkdir(store, 0700) == 0);
        ASSERT(snprintf(unitdir, sizeof(unitdir), "%s/devbuild-123-456.scope", store) > 0);
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        ASSERT(strpbrk(root, "'\n\r") == NULL && strpbrk(exe, "'\n\r") == NULL);
        int n = snprintf(command, sizeof(command),
            "cd '%s' && env -u ZCL_TEST_TMPROOT -u ZCL_TEST_TMPFS_ACTIVE "
            "ZCL_TEST_TMPFS=0 DEVBUILD_UNIT=devbuild-123-456.scope DEVBUILD_VERDICT_ROOT='%s' "
            "'%s' --jobs=2 --no-cache --retry-evidence-always-fail --exact=test_hex_codec 2>&1", gen, store, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 1);
        n = snprintf(command, sizeof(command),
            "cd '%s' && env -u ZCL_TEST_TMPROOT -u ZCL_TEST_TMPFS_ACTIVE "
            "ZCL_TEST_TMPFS=0 DEVBUILD_UNIT=devbuild-123-456.scope DEVBUILD_VERDICT_ROOT='%s' "
            "'%s' --jobs=1 --no-cache --exact=test_hex_codec 2>&1", gen, store, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 0);
        n = snprintf(command, sizeof(command),
            "cd '%s' && env -u ZCL_TEST_TMPROOT -u ZCL_TEST_TMPFS_ACTIVE "
            "ZCL_TEST_TMPFS=0 DEVBUILD_UNIT=../invalid DEVBUILD_VERDICT_ROOT='%s' "
            "'%s' --jobs=1 --no-cache --exact=test_hex_codec 2>&1", gen, store, exe);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 0);
        ASSERT(strstr(out, "unit verdict was not retained") != NULL);
        ASSERT(test_rm_rf_recursive(gen) == 0);
        /* Distinct complete files, not a reused per-unit name or temp file. */
        ASSERT(tgs_bound_receipts(unitdir));
        ASSERT(tgs_factory_observed(root, store));
        PASS();
    } _test_next:;
    if (root[0] && failures) fprintf(stderr, "bound verdict fixture retained: %s\n", root);
    else if (root[0] && test_rm_rf_recursive(root) != 0) failures++;
    return failures;
}

/* Exercise a full finite mount without filling shared tmpfs. */
static int test_tmpfs_exhaustion(void)
{
    int failures = 0;
    TEST("runner: full tmpfs falls back without overriding an explicit root") {
        struct statfs fs = {0};
        fs.f_blocks = 100;
        ASSERT(!test_tmpfs_space_available(&fs));
        fs.f_bavail = 1;
        ASSERT(test_tmpfs_space_available(&fs));
        fs.f_blocks = 0;
        fs.f_bavail = 0;
        ASSERT(test_tmpfs_space_available(&fs)); /* unbounded report */
        char root[PATH_MAX], custom[PATH_MAX];
        test_make_tmpdir(root, sizeof(root), "tgs_tmpfs", "missing");
        int n = snprintf(custom, sizeof(custom), "%s/absent", root);
        ASSERT(n > 0 && (size_t)n < sizeof(custom));
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            if (setenv("ZCL_TEST_TMPROOT", custom, 1) ||
                unsetenv("ZCL_TEST_TMPFS_ACTIVE")) _exit(1);
            test_tmpfs_guard();
            if (!getenv("ZCL_TEST_TMPROOT") ||
                strcmp(getenv("ZCL_TEST_TMPROOT"), custom)) _exit(2);
            if (setenv("ZCL_TEST_TMPFS_ACTIVE", custom, 1)) _exit(3);
            test_tmpfs_guard();
            _exit(getenv("ZCL_TEST_TMPROOT") ||
                  getenv("ZCL_TEST_TMPFS_ACTIVE") ? 4 : 0);
        }
        int status = 0;
        ASSERT(waitpid(child, &status, 0) == child);
        ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* A nested runner that inherits a live outer tmpfs root (the runner exports
 * it to every group) must put its attempt state inside it and leave the root
 * alone: only the runner that created a root may remove it. */
static int test_tmpfs_inherited_root(void)
{
    int failures = 0;
    TEST("runner: an inherited tmpfs root holds the nested attempt state and survives") {
        static char out[1024 * 1024];
        char root[PATH_MAX], outer[PATH_MAX], real[PATH_MAX], exe[PATH_MAX];
        char root_env[PATH_MAX + 32], active_env[PATH_MAX + 32], needle[PATH_MAX + 32];
        test_make_tmpdir(root, sizeof(root), "tgs_tmpfs", "inherit");
        int n = snprintf(outer, sizeof(outer), "%s/outer", root);
        ASSERT(n > 0 && (size_t)n < sizeof(outer));
        ASSERT(mkdir(outer, 0700) == 0 && realpath(outer, real) != NULL);
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        ASSERT(snprintf(root_env, sizeof(root_env), "ZCL_TEST_TMPROOT=%s", real) > 0);
        ASSERT(snprintf(active_env, sizeof(active_env), "ZCL_TEST_TMPFS_ACTIVE=%s", real) > 0);
        ASSERT(snprintf(needle, sizeof(needle), "%s/runner-state-", real) > 0);
        const char *env = tgs_fixture_executable("/usr/bin/env", "/bin/env");
        ASSERT(env != NULL);
        const char *args[] = {env, root_env, active_env, "ZCL_TEST_TMPFS=1",
            "ZCL_TEST_TMPFS_MAX_MB=2048", exe, "--jobs=1", "--no-cache",
            "--verbose", "--exact=test_hex_codec", NULL};
        bool timed_out = false;
        int rc = zcl_spawn_capture_merged_in_dir_observed(args, root, out, sizeof(out),
                                                          60000, &timed_out);
        ASSERT(!timed_out && rc == 0);
        ASSERT(strstr(out, needle) != NULL);
        ASSERT(strstr(out, "retained tmpfs root=") == NULL);
        ASSERT(tgs_count_prefixed(real, "runner-state-") >= 1);
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_tmpfs_failure_retained(void)
{
    int failures = 0;
    TEST("runner: failed tmpfs run retains attempt state") {
        static char out[1024 * 1024];
        char root[PATH_MAX], exe[PATH_MAX], state[PATH_MAX], tmpfs[PATH_MAX];
        test_make_tmpdir(root, sizeof(root), "tgs_tmpfs", "failure");
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        ASSERT(tgs_tmpfs_launch(root, exe, "ZCL_TEST_TMPFS=1", "ZCL_TEST_TMPFS_MAX_MB=2048", true, out, sizeof(out)) != 0);
        if (!strstr(out, "tmpfs unavailable or disabled")) {
            const char *p = strstr(out, "retained_state=");
            ASSERT(p != NULL && sscanf(p, "retained_state=%4095s", state) == 1);
            char *leaf = strstr(state, "/runner-state-");
            ASSERT(leaf != NULL);
            size_t len = (size_t)(leaf - state);
            ASSERT(len < sizeof(tmpfs));
            memcpy(tmpfs, state, len);
            tmpfs[len] = '\0';
            struct stat st;
            ASSERT(stat(state, &st) == 0 && S_ISDIR(st.st_mode));
            ASSERT(strstr(out, "test_parallel: retained tmpfs root=") != NULL);
            ASSERT(test_rm_rf_recursive(tmpfs) == 0);
        }
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_tmpfs_fallback(void)
{
    int failures = 0;
    TEST("runner: disabled tmpfs falls back and unsafe parent is refused") {
        static char out[1024 * 1024];
        char root[PATH_MAX], exe[PATH_MAX];
        test_make_tmpdir(root, sizeof(root), "tgs_tmpfs", "fallback");
        ASSERT(test_tmpfs_parent_safe(root));
        ASSERT(chmod(root, 0777) == 0);
        ASSERT(!test_tmpfs_parent_safe(root));
        ASSERT(chmod(root, 0700) == 0);
        struct stat parent_stat;
        ASSERT(lstat(root, &parent_stat) == 0);
        ASSERT(!test_tmpfs_parent_stat_safe(&parent_stat,
                                            parent_stat.st_uid == 0 ? 1 : 0));
        const char *old_root = getenv("ZCL_TEST_TMPROOT");
        const char *old_active = getenv("ZCL_TEST_TMPFS_ACTIVE");
        const char *old_max = getenv("ZCL_TEST_TMPFS_MAX_MB");
        char saved_root[PATH_MAX], saved_active[PATH_MAX], saved_max[64];
        ASSERT(snprintf(saved_root, sizeof(saved_root), "%s", old_root ? old_root : "") < (int)sizeof(saved_root));
        ASSERT(snprintf(saved_active, sizeof(saved_active), "%s", old_active ? old_active : "") < (int)sizeof(saved_active));
        ASSERT(snprintf(saved_max, sizeof(saved_max), "%s", old_max ? old_max : "") < (int)sizeof(saved_max));
        ASSERT(setenv("ZCL_TEST_TMPROOT", root, 1) == 0);
        ASSERT(setenv("ZCL_TEST_TMPFS_ACTIVE", root, 1) == 0);
        ASSERT(setenv("ZCL_TEST_TMPFS_MAX_MB", "0", 1) == 0);
        char selected[PATH_MAX];
        ASSERT(test_fmt_tmproot(selected, sizeof(selected)) >= 0);
        ASSERT(strstr(selected, "/test-tmp") != NULL);
        ASSERT(getenv("ZCL_TEST_TMPROOT") == NULL);
        if (*saved_root) ASSERT(setenv("ZCL_TEST_TMPROOT", saved_root, 1) == 0);
        if (*saved_active) ASSERT(setenv("ZCL_TEST_TMPFS_ACTIVE", saved_active, 1) == 0);
        if (*saved_max) ASSERT(setenv("ZCL_TEST_TMPFS_MAX_MB", saved_max, 1) == 0);
        else ASSERT(unsetenv("ZCL_TEST_TMPFS_MAX_MB") == 0);
        ASSERT(os_proc_exe_path(exe, sizeof(exe)));
        ASSERT(tgs_tmpfs_launch(root, exe, "ZCL_TEST_TMPFS=0", "ZCL_TEST_TMPFS_MAX_MB=2048", false, out, sizeof(out)) == 0);
        ASSERT(strstr(out, "tmpfs unavailable or disabled; using test-tmp") != NULL);
        ASSERT(strstr(out, "/test-tmp/runner-state-") != NULL);
        ASSERT(tgs_tmpfs_launch(root, exe, "ZCL_TEST_TMPFS=1", "ZCL_TEST_TMPFS_MAX_MB=2048", false, out, sizeof(out)) == 0);
        if (!strstr(out, "tmpfs unavailable or disabled")) {
            const char *parent = getenv("ZCL_TEST_TMPFS_PARENT");
            const char *start = strstr(out, parent ? parent : "/dev/shm/z23-scratch/");
            ASSERT(start != NULL);
            const char *end = strstr(start, "/runner-state-");
            ASSERT(end != NULL && (size_t)(end - start) < PATH_MAX);
            char tmpfs_root[PATH_MAX];
            memcpy(tmpfs_root, start, (size_t)(end - start));
            tmpfs_root[end - start] = '\0';
            ASSERT(access(tmpfs_root, F_OK) != 0 && errno == ENOENT);
        }
        ASSERT(tgs_tmpfs_launch(root, exe, "ZCL_TEST_TMPFS=1", "ZCL_TEST_TMPFS_MAX_MB=0", false, out, sizeof(out)) == 0);
        if (!strstr(out, "tmpfs unavailable or disabled")) {
            ASSERT(strstr(out, "tmpfs limit reached or usage unavailable") != NULL);
            ASSERT(strstr(out, "/test-tmp/runner-state-") != NULL);
        }
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

/* Exercise the compatibility resolver exactly as mapped fast-ci does, then
 * hand its bounded full-ID CSV to this runner without executing scenarios. */
static bool tgs_proof_resolved_csv(char *resolved, char *csv, size_t cap,
                                    struct family_expansion *seen)
{
    for (char *line = resolved; *line;) {
        char *end = strchr(line, '\n');
        if (!end) return false;
        *end = '\0';
        if (!zcl_test_group_catalog_contains(line) ||
            family_expansion_has(seen, line) ||
            !family_expansion_collect(line, seen))
            return false;
        size_t used = strlen(csv);
        int n = snprintf(csv + used, cap - used, "%s%s",
                         used ? "," : "", line);
        if (n < 0 || (size_t)n >= cap - used) return false;
        line = end + 1;
    }
    return true;
}

static bool tgs_proof_selected_output(const char *out,
                                       const struct family_expansion *seen)
{
    size_t selected = 0;
    for (const char *p = out; (p = strstr(p, "SELECTED ")) != NULL; p++)
        selected++;
    if (selected != seen->len) return false;
    for (size_t i = 0; i < seen->len; i++) {
        char line[ZCL_TEST_GROUP_FULL_MAX + 16];
        int n = snprintf(line, sizeof(line), "SELECTED %s\n", seen->ids[i]);
        if (n < 0 || (size_t)n >= sizeof(line)) return false;
        const char *found = strstr(out, line);
        if (!found || strstr(found + strlen(line), line)) return false;
    }
    return true;
}

static bool tgs_proof_runner_selection(const char *csv,
                                       const struct family_expansion *seen)
{
    char exe[PATH_MAX], command[4096];
    static char out[256 * 1024];
    if (!os_proc_exe_path(exe, sizeof(exe))) return false;
    int n = snprintf(command, sizeof(command),
        "'%s' --jobs=1 --exact=%s --no-cache --selection-only 2>&1",
        exe, csv);
    if (n < 0 || (size_t)n >= sizeof(command) ||
        capture_command(command, out, sizeof(out)) != 0 ||
        !strstr(out, "executed=0 cache_probes=0") ||
        strstr(out, "attempt group="))
        return false;
    return tgs_proof_selected_output(out, seen);
}

static bool tgs_proof_resolver_selection(const char *arguments,
                                         const char *const *plans,
                                         size_t plan_count)
{
    char command[4096], resolved[8192], csv[8192] = "";
    char expected[FAMILY_EXPAND_MAX][ZCL_TEST_GROUP_FULL_MAX];
    struct family_expansion seen = {0};
    bool truncated = true;
    size_t want = zcl_test_group_expand_plan(
        plans, plan_count, expected, FAMILY_EXPAND_MAX, &truncated);
    if (truncated || want == SIZE_MAX || want == 0)
        return false;
    int n = snprintf(command, sizeof(command),
        "" TGS_LIST " --resolve-proof %s 2>/dev/null",
        arguments);
    if (n < 0 || (size_t)n >= sizeof(command) ||
        capture_command(command, resolved, sizeof(resolved)) != 0)
        return false;
    if (!tgs_proof_resolved_csv(resolved, csv, sizeof(csv), &seen))
        return false;
    if (seen.len != want) return false;
    for (size_t i = 0; i < want; i++)
        if (!family_expansion_has(&seen, expected[i])) return false;
    return tgs_proof_runner_selection(csv, &seen);
}

static int test_proof_resolver_umbrellas(void)
{
    int failures = 0;
    TEST("proof resolver: complete umbrellas fold before exact runner dispatch") {
        const char *legacy[] = {"dev_land"};
        const char *package[] = {"zcode_package_dev"};
        const char *swarm[] = {"zcode_swarm_net"};
        const char *singleton[] = {"test_dev_land"};
        const char *partial[] = {"test_dev_land", "test_dev_land_shard_01",
                                 "test_dev_land_shard_02",
                                 "test_dev_land_shard_03"};
        const char *complete[] = {"test_dev_land", "test_dev_land_shard_01",
                                  "test_dev_land_shard_02",
                                  "test_dev_land_shard_03",
                                  "test_dev_land_shard_04",
                                  "test_dev_land_shard_05",
                                  "test_dev_land_shard_06",
                                  "test_dev_land_shard_07",
                                  "test_dev_land_shard_08"};
        ASSERT(tgs_proof_resolver_selection("dev_land", legacy, 1));
        ASSERT(tgs_proof_resolver_selection("zcode_package_dev", package, 1));
        ASSERT(tgs_proof_resolver_selection("zcode_swarm_net", swarm, 1));
        const char *selector[] = {
            "test_test_group_selector_shard_01", "test_test_group_selector_shard_02",
            "test_test_group_selector_shard_03", "test_test_group_selector_shard_04"};
        ASSERT(tgs_proof_resolver_selection("test_group_selector", selector, 4));
        ASSERT(tgs_proof_resolver_selection("test_dev_land", singleton, 1));
        ASSERT(tgs_proof_resolver_selection(
            "test_dev_land test_dev_land_shard_01 test_dev_land_shard_02 "
            "test_dev_land_shard_03", partial, 4));
        ASSERT(tgs_proof_resolver_selection(
            "test_dev_land test_dev_land_shard_01 test_dev_land_shard_02 "
            "test_dev_land_shard_03 test_dev_land_shard_04 "
            "test_dev_land_shard_05 test_dev_land_shard_06 "
            "test_dev_land_shard_07 test_dev_land_shard_08", complete, 9));
        char out[4096];
        ASSERT_EQ(capture_command(
            "" TGS_LIST " --resolve-proof test_api dev_land "
            "test_api 2>/dev/null", out, sizeof(out)), 0);
        ASSERT_STR_EQ(out, "test_api\ntest_dev_land_shard_01\n"
            "test_dev_land_shard_02\ntest_dev_land_shard_03\n"
            "test_dev_land_shard_04\ntest_dev_land_shard_05\n"
            "test_dev_land_shard_06\ntest_dev_land_shard_07\n"
            "test_dev_land_shard_08\ntest_dev_land_selfupgrade\n"
            "test_dev_land_window\n"
            "test_dev_land_remote\n");
        ASSERT_EQ(capture_command(
            "" TGS_LIST " --resolve-proof dev_land "
            "test_dev_land_missing 2>/dev/null", out, sizeof(out)), 1);
        ASSERT_STR_EQ(out, "");
        PASS();
    } _test_next:;
    return failures;
}

static bool tgs_glob_cases(void)
{
    const struct { const char *pattern, *text; bool pathname, expected; }
        glob_cases[] = {
            {"a\\*b", "a*b", false, true},
            {"[a-c]", "b", false, true},
            {"[!a-c]", "b", false, false},
            {"[^a-c]", "z", false, true},
            {"[\\]]", "]", false, true},
            {"[a-\\c]", "b", false, true},
            {"[abc", "[abc", false, true},
            {"[abc", "a", false, false},
            {"a**b", "a/x/b", false, true},
            {"a**b", "a/x/b", true, false},
            {"a?b", "a/b", true, false},
            {"a[/]b", "a/b", true, false},
            {"a/b", "a/b", true, true},
        };
    for (size_t i = 0; i < sizeof(glob_cases) / sizeof(glob_cases[0]); i++)
        if (platform_glob_match(glob_cases[i].pattern, glob_cases[i].text,
                                glob_cases[i].pathname) != glob_cases[i].expected)
            return false;
    return true;
}

static int test_proof_resolver_umbrella_sources(void)
{
    int failures = 0;
    TEST("proof resolver: declaration fixtures fail closed without changing exact modes") {
        char root[PATH_MAX], registry[PATH_MAX], families[PATH_MAX];
        char umbrellas[PATH_MAX], env[4 * PATH_MAX + 160];
        char command[4 * PATH_MAX + 512], out[4096];
        test_make_tmpdir(root, sizeof(root), "tgs_umbrella", "sources");
        int n = snprintf(registry, sizeof(registry), "%s/catalog.def", root);
        ASSERT(n > 0 && (size_t)n < sizeof(registry));
        n = snprintf(families, sizeof(families), "%s/families.def", root);
        ASSERT(n > 0 && (size_t)n < sizeof(families));
        n = snprintf(umbrellas, sizeof(umbrellas), "%s/umbrellas.def", root);
        ASSERT(n > 0 && (size_t)n < sizeof(umbrellas));
        ASSERT(tgs_write_file(registry, "ZCL_TEST_GROUP(dev_land)\n"
            "ZCL_TEST_GROUP(dev_land_shard_01)\n"
            "ZCL_TEST_GROUP(dev_land_shard_02)\n"
            "ZCL_TEST_GROUP(dev_land_window)\n"));
        ASSERT(tgs_write_file(families, "/* no declared families */\n"));
        ASSERT(tgs_write_file(umbrellas, "/* multiline declaration */\n"
            "ZCL_TEST_GROUP_UMBRELLA(\n"
            "  \"test_dev_land\",\n  \"test_dev_land_shard_*\"\n)\n"));
        n = snprintf(env, sizeof(env),
            "ZCL_TEST_REGISTRY_SRC='%s' ZCL_TEST_PROOF_FAMILIES_SRC='%s' "
            "ZCL_TEST_UMBRELLAS_SRC='%s'", registry, families, umbrellas);
        ASSERT(n > 0 && (size_t)n < sizeof(env));
        n = snprintf(command, sizeof(command),
            "%s " TGS_LIST " --resolve-proof dev_land "
            "2>/dev/null", env);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 0);
        ASSERT_STR_EQ(out, "test_dev_land_shard_01\n"
            "test_dev_land_shard_02\ntest_dev_land_window\n");
        /* The bootstrap case pattern must agree with native byte-wise globs,
         * including classes/ranges and both negation spellings. Select only
         * shard 01 so a missing matching shard prevents subsumption. */
        const char *patterns[] = {
            "test_dev_land_shard_0?", "test_dev_land_shard_0[1-2]",
            "test_dev_land_shard_0[1]", "test_dev_land_shard_0[!2]",
            "test_dev_land_shard_0[^2]", "test_dev_land_shard_0[!1]",
            "test_unregistered_*",
        };
        for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
            char declaration[512], partial[4 * PATH_MAX + 512];
            n = snprintf(declaration, sizeof(declaration),
                "ZCL_TEST_GROUP_UMBRELLA(\"test_dev_land\", \"%s\")\n",
                patterns[i]);
            ASSERT(n > 0 && (size_t)n < sizeof(declaration));
            ASSERT(tgs_write_file(umbrellas, declaration));
            n = snprintf(partial, sizeof(partial),
                "%s " TGS_LIST " --resolve-proof "
                "test_dev_land test_dev_land_shard_01 2>/dev/null", env);
            ASSERT(n > 0 && (size_t)n < sizeof(partial));
            ASSERT_EQ(capture_command(partial, out, sizeof(out)), 0);
            bool folds = platform_glob_match(
                patterns[i], "test_dev_land_shard_01", false) &&
                !platform_glob_match(
                    patterns[i], "test_dev_land_shard_02", false);
            ASSERT_STR_EQ(out, folds ? "test_dev_land_shard_01\n" :
                "test_dev_land\ntest_dev_land_shard_01\n");
        }
        ASSERT(tgs_glob_cases());
        /* The unrelated canonical declarations are harmless when the fixture
         * registry does not contain their umbrellas. */
        ASSERT(tgs_write_file(umbrellas,
            "ZCL_TEST_GROUP_UMBRELLA(\"test_absent\", \"test_absent_shard_*\")\n"));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 0);
        ASSERT_STR_EQ(out, "test_dev_land\ntest_dev_land_shard_01\n"
            "test_dev_land_shard_02\ntest_dev_land_window\n");
        ASSERT(tgs_write_file(umbrellas, "/* no umbrellas */\n"));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 0);
        ASSERT_STR_EQ(out, "test_dev_land\ntest_dev_land_shard_01\n"
            "test_dev_land_shard_02\ntest_dev_land_window\n");
        const char *bad[] = {
            "ZCL_TEST_GROUP_UMBRELLA(\"test_dev_land\",\n",
            "ZCL_TEST_GROUP_UMBRELLA(\"test_dev_land\", "
            "\"test_dev_land_shard_*\", \"extra\")\n",
            "/* unterminated comment\n",
            "ZCL_TEST_GROUP_UMBRELLA(\"test_dev_land\", "
            "\"test_dev_land_shard_[[:digit:]]\")\n",
            "ZCL_TEST_GROUP_UMBRELLA(\"test_dev_land\", "
            "\"test_dev_land_shard_0\\\\?\")\n",
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ASSERT(tgs_write_file(umbrellas, bad[i]));
            ASSERT_EQ(capture_command(command, out, sizeof(out)), 1);
            ASSERT_STR_EQ(out, "");
        }
        char long_pattern[PLATFORM_GLOB_INPUT_MAX + 2];
        char long_declaration[PLATFORM_GLOB_INPUT_MAX + 128];
        memset(long_pattern, '*', sizeof(long_pattern) - 1);
        long_pattern[sizeof(long_pattern) - 1] = '\0';
        ASSERT(!platform_glob_match(long_pattern, "test_dev_land", false));
        n = snprintf(long_declaration, sizeof(long_declaration),
            "ZCL_TEST_GROUP_UMBRELLA(\"test_dev_land\", \"%s\")\n",
            long_pattern);
        ASSERT(n > 0 && (size_t)n < sizeof(long_declaration));
        ASSERT(tgs_write_file(umbrellas, long_declaration));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 1);
        ASSERT_STR_EQ(out, "");
        ASSERT(remove(umbrellas) == 0);
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 1);
        ASSERT_STR_EQ(out, "");
        n = snprintf(command, sizeof(command),
            "%s " TGS_LIST " --resolve-exact-set dev_land "
            "2>/dev/null", env);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 0);
        ASSERT_STR_EQ(out, "test_dev_land\n");
        n = snprintf(command, sizeof(command),
            "%s " TGS_LIST " --resolve-exact dev_land "
            "2>/dev/null", env);
        ASSERT(n > 0 && (size_t)n < sizeof(command));
        ASSERT_EQ(capture_command(command, out, sizeof(out)), 0);
        ASSERT_STR_EQ(out, "test_dev_land\n");
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

#if defined(__linux__)
/* Every runner these cases start reaps and creates scratch roots; a private
 * parent inside this runner's tmpfs root keeps them off the real
 * /dev/shm/z23-scratch and gets them reaped even if this run is killed. */
static int tgs_tmpfs_cases(void)
{
    char parent[PATH_MAX];
    int failures = 0;
    /* Inside the runner's own tmpfs root, which is reaped; on failure the cases
     * must not run at all, never against the real parent. */
    bool private_parent = scratch_reap_private_parent(parent, sizeof(parent), "selector") >= 0 &&
                          setenv("ZCL_TEST_TMPFS_PARENT", parent, 1) == 0;
    if (!private_parent) {
        fprintf(stderr, "selector: cannot make a private tmpfs parent: %s\n", strerror(errno));
        return 1;
    }
    failures += test_tmpfs_fallback();
    failures += test_tmpfs_exhaustion();
    failures += test_tmpfs_inherited_root();
    failures += test_tmpfs_failure_retained();
    failures += test_tmpfs_early_exit_removed();
    (void)unsetenv("ZCL_TEST_TMPFS_PARENT");
    if (test_rm_rf_recursive(parent) != 0) failures++;
    return failures + scratch_reap_run_cases();
}
#endif

static int tgs_run_case(unsigned shard, unsigned owner, int (*run)(void))
{
    return shard == 0 || shard == owner ? run() : 0;
}

/* Shard zero preserves the original order, including the shared snapshot. */
static int tgs_run_shard(unsigned shard)
{
    if (g_tgs_state_probe) return tgs_state_probe();
    int failures = 0;
    if (!selector_timing_dir_init()) {
        fprintf(stderr, "selector: private timing dir setup failed\n");
        return 1;
    }
#if !defined(_WIN32)
    failures += tgs_run_case(shard, 2, test_runner_marker_lines);
#endif
#if defined(__linux__)
    failures += tgs_run_case(shard, 4, tgs_durable_verdict);
    failures += tgs_run_case(shard, 4, tgs_tmpfs_cases);
#endif
    failures += tgs_run_case(shard, 3, test_runner_private_state);
    failures += tgs_run_case(shard, 2, test_runner_retry_evidence);
    failures += tgs_run_case(shard, 3, test_runner_diagnostic_once);
    failures += tgs_run_case(shard, 4, test_runner_case_filter);
    failures += tgs_run_case(shard, 2, test_runner_case_refusals);
    failures += tgs_run_case(shard, 4, test_runner_case_name_order);
    failures += tgs_run_case(shard, 3, test_runner_case_exit);
    failures += tgs_run_case(shard, 3, test_runner_case_inspection);
    failures += tgs_run_case(shard, 2, test_runner_case_env_inspection);
    failures += tgs_run_case(shard, 2, test_runner_case_source_refusal);
#if defined(ZCL_TESTING) && !defined(_WIN32)
    failures += tgs_run_case(shard, 2, test_runner_case_seam);
#endif
#if !defined(_WIN32)
    failures += tgs_run_case(shard, 2, test_runner_signal_diagnostic);
#endif
    failures += tgs_run_case(shard, 2, test_runner_retry_probe_bounds);
    failures += tgs_run_case(shard, 2, test_runner_state_setup_refuses);
    failures += tgs_run_case(shard, 4, test_runner_group_home_is_private);
    failures += tgs_run_case(shard, 2, test_exact_default_parallel_jobs);
    failures += tgs_run_case(shard, 3, test_exact_verifier_prerequisites);
    failures += tgs_run_case(shard, 3, test_inventory_standalone_admission);
    failures += tgs_run_case(shard, 4, test_epoch_query_fallback);
    failures += tgs_run_case(shard, 3, test_compile_scope_proof);
    failures += tgs_run_case(shard, 4, test_runner_build_needs_selection);
    failures += tgs_run_case(shard, 3, test_tmpdir_recursive_cleanup);
    failures += tgs_run_case(shard, 3, test_cleanup_path_namespaces);
#if !defined(_WIN32)
    if (shard == 0 || shard == 2)
        for (int mode = 0; mode < 5; ++mode)
            failures += test_cleanup_symlink_boundary(mode);
#endif
    failures += tgs_run_case(shard, 3, test_selector_predicate);
    failures += tgs_run_case(shard, 4, test_runner_timing_arithmetic);
#if defined(__linux__)
    failures += tgs_run_case(shard, 3, test_runner_waited_child_cpu);
#endif
    failures += tgs_run_case(shard, 4, test_registry_exact_resolution);
    failures += tgs_run_case(shard, 4, test_exact_set_diagnostics);
    failures += tgs_run_case(shard, 3, test_exact_set_mixed);
    failures += tgs_run_case(shard, 4, test_exact_set_empty);
    failures += tgs_run_case(shard, 4, test_exact_set_valid);
    failures += tgs_run_case(shard, 4, test_exact_set_space_separator);
    failures += tgs_run_case(shard, 4, test_declared_family_expansion);
    failures += tgs_run_case(shard, 4, test_umbrella_groups);
    failures += tgs_run_case(shard, 4, test_umbrella_runner_fold);
    failures += tgs_run_case(shard, 3, test_dev_land_runner_fold);
    failures += tgs_run_case(shard, 3, test_proof_resolver_umbrellas);
    failures += tgs_run_case(shard, 3, test_proof_resolver_umbrella_sources);
    failures += tgs_run_case(shard, 4, test_selection_only_invalid);
    failures += tgs_run_case(shard, 4, test_selection_only_no_acquisition);
    failures += tgs_run_case(shard, 2, test_selection_only_conflicts);
    failures += tgs_run_case(shard, 2, test_native_catalog_resolution);
    failures += tgs_run_case(shard, 2, test_mixed_plan_union);
    failures += tgs_run_case(shard, 3, test_process_sensitive_groups_are_catalog_exclusive);
    const bool run_source = shard == 0 || shard == 1;
    char source[PATH_MAX] = {0};
    if (run_source) failures += test_runner_exact_selection(source);
    if (run_source) failures += test_runner_no_cache_outranks_env(source);
    failures += tgs_run_case(shard, 2, test_dispatch_order_pure);
    failures += tgs_run_case(shard, 2, test_failure_priority_history);
#if !defined(_WIN32)
    failures += tgs_run_case(shard, 4, test_priority_recent_history);
    failures += tgs_run_case(shard, 2, test_priority_bound_history_dispatch);
#endif
    failures += tgs_run_case(shard, 4, test_dispatch_weights_read);
    failures += tgs_run_case(shard, 3, test_dispatch_weights_framing);
    failures += tgs_run_case(shard, 3, test_dispatch_weights_regenerate);
    failures += tgs_run_case(shard, 3, test_runner_dispatches_longest_first);
    failures += tgs_run_case(shard, 2, test_failure_priority_phase_barrier);
    if (run_source) failures += test_failure_priority_cached_groups(source);
    if (run_source) failures += tgs_remove_snapshot(source);
    failures += tgs_run_case(shard, 3, test_assert_macros_report_where_and_what);
    failures += tgs_run_case(shard, 3, test_assert_messages_name_file_line_and_values);
    failures += tgs_run_case(shard, 2, test_verdict_json_zero_failures);
    failures += tgs_run_case(shard, 3, test_verdict_json_two_failures);
    failures += tgs_run_case(shard, 4, test_verdict_json_over_cap);
    failures += tgs_run_case(shard, 4, test_verdict_json_quoted_name);
    test_cleanup_tmpdir(g_tgs_timing_dir);
    return failures;
}

int test_test_group_selector(void) { return tgs_run_shard(0); }
int test_test_group_selector_shard_01(void) { return tgs_run_shard(1); }
int test_test_group_selector_shard_02(void) { return tgs_run_shard(2); }
int test_test_group_selector_shard_03(void) { return tgs_run_shard(3); }
int test_test_group_selector_shard_04(void) { return tgs_run_shard(4); }

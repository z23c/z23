/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for platform/modules/util/spawn.{h,c} — no-shell process-spawn primitives
 * (zcl_spawn_detached, zcl_spawn_capture). */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "platform/time_compat.h"
#include "util/spawn.h"
#include "command/native_app_receive_job.h"
#include "command/native_command.h"
#include "json/json.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
#endif
#include <time.h>
#include <unistd.h>
#if !defined(_WIN32)

static bool spawn_contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

static bool spawn_cancel_after_poll(void *opaque)
{
    unsigned *polls = opaque;
    (*polls)++;
    return *polls >= 2;
}

/* Case 1: detached run execs a real binary that writes to a log file, the
 * log ends up containing the expected output, and NO zombie child of this
 * process is left behind (the grandchild is reparented to init/subreaper;
 * the intermediate child was reaped inside zcl_spawn_detached). */
static int test_spawn_detached_writes_log_no_zombie(void)
{
    int failures = 0;
    TEST("spawn: detached run writes log, leaves no zombie") {
        char log_path[128];
        snprintf(log_path, sizeof(log_path),
                 "/tmp/test_spawn_detached_%d.log", (int)getpid());
        unlink(log_path);

        const char *argv[] = { "/bin/echo",
                               "hello-from-zcl-spawn-detached", NULL };
        struct zcl_result r = zcl_spawn_detached(argv, log_path);
        ASSERT(r.ok);

        /* The grandchild runs asynchronously; poll briefly for its output. */
        char buf[256] = {0};
        bool got = false;
        for (int i = 0; i < 100 && !got; i++) {   /* up to ~2s */
            FILE *f = fopen(log_path, "r");
            if (f) {
                size_t n = fread(buf, 1, sizeof(buf) - 1, f);
                buf[n] = '\0';
                fclose(f);
                if (n > 0) got = true;
            }
            if (!got) nanosleep(&(struct timespec){ .tv_nsec = 20 * 1000 * 1000 }, NULL); /* real-clock: pre-existing bounded poll loop, seeded when check_no_real_clock_test_deadline.sh was introduced */
        }
        ASSERT(got);
        ASSERT(spawn_contains(buf, "hello-from-zcl-spawn-detached"));

        /* No child of THIS process should remain: the intermediate child
         * was reaped internally, and the grandchild is not our child. */
        int st = 0;
        pid_t w = waitpid(-1, &st, WNOHANG);
        ASSERT(w == -1 && errno == ECHILD);

        unlink(log_path);
        PASS();
    } _test_next:;
    return failures;
}

/* Case 2: a detached child receives bounded bytes on stdin. The marker is not
 * present in argv: /bin/cat can emit it only by reading the private stream. */
static int test_spawn_detached_delivers_private_stdin(void)
{
    int failures = 0;
    TEST("spawn: detached input is delivered through stdin") {
        char log_path[128];
        snprintf(log_path, sizeof(log_path),
                 "/tmp/test_spawn_detached_input_%d.log", (int)getpid());
        unlink(log_path);

        static const char marker[] = "private-stdin-presentation-marker\n";
        const char *argv[] = { "/bin/cat", NULL };
        struct zcl_result r = zcl_spawn_detached_input(
            argv, marker, sizeof(marker) - 1u, log_path);
        ASSERT(r.ok);

        char buf[256] = {0};
        bool got = false;
        for (int i = 0; i < 100 && !got; i++) {
            FILE *f = fopen(log_path, "r");
            if (f) {
                size_t n = fread(buf, 1, sizeof(buf) - 1u, f);
                buf[n] = '\0';
                fclose(f);
                got = spawn_contains(buf, marker);
            }
            if (!got)
                nanosleep(&(struct timespec){ .tv_nsec = 20 * 1000 * 1000 }, /* real-clock: pre-existing bounded poll loop, seeded when check_no_real_clock_test_deadline.sh was introduced */
                          NULL);
        }
        ASSERT(got);

        unsigned char oversized[ZCL_SPAWN_INPUT_MAX + 1u];
        struct zcl_result rejected = zcl_spawn_detached_input(
            argv, oversized, sizeof(oversized), log_path);
        ASSERT(!rejected.ok);

        unlink(log_path);
        PASS();
    } _test_next:;
    return failures;
}

/* Case 3: capture returns the child's stdout. */
static int test_spawn_capture_echo(void)
{
    int failures = 0;
    TEST("spawn: capture returns argv echo output") {
        const char *argv[] = { "/bin/echo", "hello-spawn-capture", NULL };
        char buf[256] = {0};
        int rc = zcl_spawn_capture(argv, buf, sizeof(buf), 3000);
        ASSERT(rc == 0);
        ASSERT(spawn_contains(buf, "hello-spawn-capture"));
        PASS();
    } _test_next:;
    return failures;
}

/* A spawned child answers in the default envelope: Z23_OUTPUT=compact in the
 * parent is not inherited, every other variable is. */
static int test_spawn_capture_drops_z23_output(void)
{
    int failures = 0;
    TEST("spawn: capture child does not inherit Z23_OUTPUT but keeps the rest of the environment") {
        const char *argv[] = { "/bin/sh", "-c",
            "printf '%s|%s' \"${Z23_OUTPUT-unset}\" \"${Z23_SPAWN_KEEP-lost}\"", NULL };
        char buf[128] = {0};
        char *old = getenv("Z23_OUTPUT") ? strdup(getenv("Z23_OUTPUT")) : NULL;
        ASSERT(setenv("Z23_OUTPUT", "compact", 1) == 0);
        ASSERT(setenv("Z23_SPAWN_KEEP", "kept", 1) == 0);
        int rc = zcl_spawn_capture(argv, buf, sizeof(buf), 3000);
        ASSERT(getenv("Z23_OUTPUT") != NULL); /* the parent keeps its own setting */
        if (old) (void)setenv("Z23_OUTPUT", old, 1);
        else (void)unsetenv("Z23_OUTPUT");
        free(old);
        (void)unsetenv("Z23_SPAWN_KEEP");
        ASSERT(rc == 0);
        ASSERT_STR_EQ(buf, "unset|kept");
        PASS();
    } _test_next:;
    return failures;
}

#if defined(__linux__)
static int test_spawn_capture_pinned_fd(void)
{
    int failures = 0;
    TEST("spawn: pinned executable ignores a missing pathname") {
        /* A shell, not /bin/echo: Ubuntu 26.04's echo is the uutils
         * multicall binary, which picks its applet from the exec path
         * ("/dev/fd/N" under fexecve) and refuses to run. */
        int fd = open("/bin/sh", O_RDONLY | O_CLOEXEC);
        ASSERT(fd >= 0);
        const char *argv[] = { "/no/such/spawn-image", "-c",
                               "echo pinned-executable-ran", NULL };
        char buf[128] = {0};
        int rc = zcl_spawn_capture_cancelable_fd(fd, argv, buf,
                                                  sizeof(buf), 3000,
                                                  NULL, NULL, NULL);
        close(fd);
        ASSERT(rc == 0);
        ASSERT(spawn_contains(buf, "pinned-executable-ran"));
        PASS();
    } _test_next:;
    return failures;
}
#endif

/* Case 4: capture timeout kills a sleeping child within the budget. */
static int test_spawn_capture_timeout_kills(void)
{
    int failures = 0;
    TEST("spawn: observed capture names timeout and SIGKILLs its child") {
        const char *argv[] = { "/bin/sleep", "5", NULL };
        char buf[64] = {0};
        bool timed_out = false;
        int64_t t0 = platform_time_monotonic_ms();
        int rc = zcl_spawn_capture_observed(
            argv, buf, sizeof(buf), 200, &timed_out);
        int64_t elapsed = platform_time_monotonic_ms() - t0;
        ASSERT(elapsed < 1500);          /* generous over the 200ms budget */
        ASSERT(rc == 128 + SIGKILL);     /* killed, not a clean exit */
        ASSERT(timed_out);
        const char *echo_argv[] = { "/bin/echo", "completed", NULL };
        timed_out = true;
        rc = zcl_spawn_capture_observed(
            echo_argv, buf, sizeof(buf), 3000, &timed_out);
        ASSERT(rc == 0);
        ASSERT(!timed_out);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_capture_eof_remains_bounded(void)
{
    int failures = 0;
    TEST("spawn: deadline and cancellation remain active after stdout EOF") {
        const char *argv[] = { "/bin/sh", "-c",
            "printf eof-marker; exec 1>&-; exec /bin/sleep 5", NULL };
        char buf[64] = {0};
        bool timed_out = false;
        int64_t start = platform_time_monotonic_ms();
        int rc = zcl_spawn_capture_observed(
            argv, buf, sizeof(buf), 200, &timed_out);
        int64_t elapsed = platform_time_monotonic_ms() - start;
        ASSERT(timed_out);
        ASSERT(rc == 128 + SIGKILL);
        ASSERT(elapsed < 1500);
        ASSERT(strcmp(buf, "eof-marker") == 0);

        unsigned polls = 0;
        bool cancelled = false;
        const char *silent[] = { "/bin/sh", "-c",
            "exec 1>&-; exec /bin/sleep 5", NULL };
        start = platform_time_monotonic_ms();
        rc = zcl_spawn_capture_cancelable(
            silent, buf, sizeof(buf), 5000, spawn_cancel_after_poll, &polls,
            &cancelled);
        elapsed = platform_time_monotonic_ms() - start;
        ASSERT(cancelled);
        ASSERT(rc == 128 + SIGKILL);
        ASSERT(elapsed < 1500);
        const char *done[] = { "/bin/sh", "-c", "exec 1>&-; exit 7", NULL };
        timed_out = true;
        rc = zcl_spawn_capture_observed(done, buf, sizeof(buf), 3000, &timed_out);
        ASSERT(rc == 7);
        ASSERT(!timed_out);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_capture_inherited_pipe_exits_promptly(void)
{
    int failures = 0;
    TEST("spawn: exited command does not wait for a descendant's stdout") {
        const char *argv[] = { "/bin/sh", "-c",
            "(/bin/sleep 5) & printf inherited-pipe; exit 0", NULL };
        char buf[64] = {0};
        bool timed_out = true;
        int64_t start = platform_time_monotonic_ms();
        int rc = zcl_spawn_capture_observed(
            argv, buf, sizeof(buf), 3000, &timed_out);
        int64_t elapsed = platform_time_monotonic_ms() - start;
        ASSERT(rc == 0);
        ASSERT(!timed_out);
        ASSERT(strcmp(buf, "inherited-pipe") == 0);
        ASSERT(elapsed < 1000);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_capture_inherited_pipe_writing(void)
{
    int failures = 0;
    TEST("spawn: continuously writing descendant cannot hold capture") {
        const char *argv[] = { "/bin/sh", "-c",
            "printf direct-exit; (while :; do printf x; done) & exit 0",
            NULL };
        char buf[128] = {0};
        bool timed_out = true;
        int64_t start = platform_time_monotonic_ms();
        int rc = zcl_spawn_capture_observed(
            argv, buf, sizeof(buf), 3000, &timed_out);
        int64_t elapsed = platform_time_monotonic_ms() - start;
        ASSERT(rc == 0);
        ASSERT(!timed_out);
        ASSERT(strstr(buf, "direct-exit") != NULL);
        ASSERT(elapsed < 1000);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_capture_cancel_kills(void)
{
    int failures = 0;
    TEST("spawn: durable callback promptly cancels a process group") {
        const char *argv[] = { "/bin/sleep", "5", NULL };
        char buf[64] = {0};
        unsigned polls = 0;
        bool cancelled = false;
        int64_t t0 = platform_time_monotonic_ms();
        int rc = zcl_spawn_capture_cancelable(
            argv, buf, sizeof(buf), 5000, spawn_cancel_after_poll, &polls,
            &cancelled);
        int64_t elapsed = platform_time_monotonic_ms() - t0;
        ASSERT(cancelled);
        ASSERT(polls >= 2);
        ASSERT(elapsed < 1500);
        ASSERT(rc == 128 + SIGKILL);
        PASS();
    } _test_next:;
    return failures;
}

/* Case 5: capture is ECHILD-tolerant — under a process-wide SA_NOCLDWAIT
 * SIGCHLD disposition (exactly as alerts.c:287-291 installs), waitpid()
 * fails ECHILD internally, yet the captured output is still valid and the
 * documented "exit status unknown -> 0" contract holds. The SIGCHLD
 * disposition is restored BEFORE any ASSERT (ASSERT does goto _test_next on
 * failure), so a failing assert cannot leave the disposition altered. */
static int test_spawn_capture_echild_tolerant(void)
{
    int failures = 0;
    TEST("spawn: capture tolerates ECHILD under SA_NOCLDWAIT") {
        struct sigaction old;
        memset(&old, 0, sizeof(old));
        sigaction(SIGCHLD, NULL, &old);

        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_DFL;
        sa.sa_flags = SA_NOCLDWAIT;
        sigaction(SIGCHLD, &sa, NULL);

        const char *argv[] = { "/bin/echo", "echild-marker", NULL };
        char buf[256] = {0};
        int rc = zcl_spawn_capture(argv, buf, sizeof(buf), 3000);

        /* Restore BEFORE asserting — see comment above. */
        sigaction(SIGCHLD, &old, NULL);

        ASSERT(rc == 0);
        ASSERT(spawn_contains(buf, "echild-marker"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_capture_echild_inherited_writer(void)
{
    int failures = 0;
    TEST("spawn: SA_NOCLDWAIT capture retires inherited writer group") {
        struct sigaction old = {0}, sa = {0};
        sigaction(SIGCHLD, NULL, &old);
        sa.sa_handler = SIG_DFL;
        sa.sa_flags = SA_NOCLDWAIT;
        sigaction(SIGCHLD, &sa, NULL);

        const char *argv[] = { "/bin/sh", "-c",
            "printf '%s ' \"$$\"; (while :; do printf x; done) & exit 0",
            NULL };
        char buf[128] = {0};
        int64_t start = platform_time_monotonic_ms();
        int rc = zcl_spawn_capture(argv, buf, sizeof(buf), 3000);
        int64_t elapsed = platform_time_monotonic_ms() - start;
        sigaction(SIGCHLD, &old, NULL);

        char *end = NULL;
        long group = strtol(buf, &end, 10);
        bool group_gone = false;
        for (int i = 0; i < 50 && group > 1; i++) {
            if (kill((pid_t)-group, 0) != 0 && errno == ESRCH) {
                group_gone = true;
                break;
            }
            struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000};
            nanosleep(&pause, NULL); /* real-clock: kernel group teardown has no fake-clock seam */
        }
        ASSERT(rc == 0);
        ASSERT(elapsed < 1000);
        ASSERT(end && *end == ' ' && group > 1);
        ASSERT(group_gone);
        PASS();
    } _test_next:;
    return failures;
}

/* Case 6: oversized output truncates cleanly at cap without deadlocking.
 * The child writes ~100 KB (well past a 64 KB pipe buffer), so the parent's
 * drain-and-discard path is exercised; only cap-1 bytes are retained and the
 * buffer stays NUL-terminated. Completion is via EOF-drain (well under the
 * timeout), not the kill path. (100 KB stays under Linux's per-argv-element
 * MAX_ARG_STRLEN limit of 128 KB, while still exceeding the pipe buffer.) */
static int test_spawn_capture_truncates_oversized(void)
{
    int failures = 0;
    TEST("spawn: capture truncates oversized output cleanly") {
        static char big[100000];
        memset(big, 'A', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';

        const char *argv[] = { "/bin/echo", big, NULL };
        char buf[100] = {0};
        int64_t t0 = platform_time_monotonic_ms();
        int rc = zcl_spawn_capture(argv, buf, sizeof(buf), 5000);
        int64_t elapsed = platform_time_monotonic_ms() - t0;

        ASSERT(rc == 0);
        ASSERT(strlen(buf) == sizeof(buf) - 1);   /* exactly 99 bytes */
        ASSERT(buf[sizeof(buf) - 1] == '\0');
        bool all_a = true;
        for (size_t i = 0; i < sizeof(buf) - 1; i++)
            if (buf[i] != 'A') { all_a = false; break; }
        ASSERT(all_a);
        ASSERT(elapsed < 2000);   /* drained via EOF, not the 5s timeout */
        PASS();
    } _test_next:;
    return failures;
}

/* Case 7: with the DEFAULT SIGCHLD disposition (no SA_NOCLDWAIT — exactly the
 * process state after alerts.c stopped installing it as the LAST step of
 * os-substrate Rung 0), zcl_spawn_capture()'s internal waitpid() returns a
 * REAL exit code: /bin/false exits 1, /bin/true exits 0. This is the proof
 * that removing the process-wide SA_NOCLDWAIT install made child exit statuses
 * trustworthy again (under SA_NOCLDWAIT both would collapse to the documented
 * "unknown -> 0"). SIGCHLD is saved/restored around the test. */
static int test_spawn_capture_real_exit_code(void)
{
    int failures = 0;
    TEST("spawn: capture returns real exit codes without SA_NOCLDWAIT") {
        struct sigaction old;
        memset(&old, 0, sizeof(old));
        sigaction(SIGCHLD, NULL, &old);

        struct sigaction dfl;
        memset(&dfl, 0, sizeof(dfl));
        dfl.sa_handler = SIG_DFL;      /* NO SA_NOCLDWAIT */
        sigaction(SIGCHLD, &dfl, NULL);

        char buf[64] = {0};
        const char *false_argv[] = { "/usr/bin/false", NULL };
        int rc_false = zcl_spawn_capture(false_argv, buf, sizeof(buf), 3000);
        const char *true_argv[] = { "/usr/bin/true", NULL };
        int rc_true = zcl_spawn_capture(true_argv, buf, sizeof(buf), 3000);

        sigaction(SIGCHLD, &old, NULL);   /* restore BEFORE asserting */

        ASSERT(rc_false == 1);   /* real non-zero exit, not ECHILD -> 0 */
        ASSERT(rc_true == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Case 8: a CLI that refuses pipe-backed stdio observes a real controlling
 * terminal, while the caller still receives a bounded transcript and exact
 * timeout evidence.  /usr/bin/tty is the smallest external oracle for the
 * property: it exits nonzero when stdin is not a terminal. */
static int test_spawn_pty_capture_observes_terminal(void)
{
    int failures = 0;
    TEST("spawn: PTY capture presents a terminal and preserves timeout") {
        const char *tty_argv[] = { "/usr/bin/tty", NULL };
        char buf[256] = {0};
        bool timed_out = true;
        int rc = zcl_spawn_pty_capture_observed(
            tty_argv, buf, sizeof(buf), 3000, &timed_out);
        ASSERT(rc == 0);
        ASSERT(!timed_out);
        ASSERT(spawn_contains(buf, "/dev/"));

        const char *sleep_argv[] = { "/bin/sleep", "5", NULL };
        int64_t t0 = platform_time_monotonic_ms();
        rc = zcl_spawn_pty_capture_observed(
            sleep_argv, buf, sizeof(buf), 200, &timed_out);
        int64_t elapsed = platform_time_monotonic_ms() - t0;
        ASSERT(rc == 128 + SIGKILL);
        ASSERT(timed_out);
        ASSERT(elapsed < 1500);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_capture_in_dir(void)
{
    int failures = 0;
    TEST("spawn: capture in a directory runs the child there") {
        const char *argv[] = { "/bin/sh", "-c", "pwd -P", NULL };
        char buf[128] = {0};
        bool timed_out = true;
        int rc = zcl_spawn_capture_in_dir_observed(
            argv, "/usr", buf, sizeof(buf), 3000, &timed_out);
        ASSERT(rc == 0);
        ASSERT(!timed_out);
        ASSERT(strcmp(buf, "/usr\n") == 0);
        char same[128] = {0};
        ASSERT(zcl_spawn_capture_in_dir_observed(
                   argv, NULL, same, sizeof(same), 3000, NULL) == 0);
        char here[128] = {0};
        ASSERT(zcl_spawn_capture_observed(
                   argv, here, sizeof(here), 3000, NULL) == 0);
        ASSERT(strcmp(same, here) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_capture_in_dir_fails_closed(void)
{
    int failures = 0;
    TEST("spawn: an unenterable directory never runs the child elsewhere") {
        const char *argv[] = { "/bin/sh", "-c", "echo child-ran", NULL };
        char buf[128] = {0};
        int rc = zcl_spawn_capture_in_dir_observed(
            argv, "/nonexistent-zcl-spawn-dir", buf, sizeof(buf), 3000, NULL);
        ASSERT(rc != 0);
        ASSERT(!spawn_contains(buf, "child-ran"));
        PASS();
    } _test_next:;
    return failures;
}

/* Receive's worker uses real trusted native executables, never a shell. */
static int test_receive_job_invalid(void)
{
    int failures = 0;
    struct json_value input; json_init(&input); json_set_object(&input);
    struct app_receive_job *job = NULL;
    uint64_t before = zcl_spawn_launch_count();
    bool bad_path = app_receive_job_start("relative", APP_RECEIVE_JOB_OPEN, &input, &job) == APP_RECEIVE_JOB_BAD_INPUT;
    bool bad_kind = app_receive_job_start("/bin/echo", (enum app_receive_job_command)99, &input, &job) == APP_RECEIVE_JOB_BAD_INPUT;
    bool bad_input = app_receive_job_start("/bin/echo", APP_RECEIVE_JOB_OPEN, NULL, &job) == APP_RECEIVE_JOB_BAD_INPUT;
    struct app_receive_job_result result;
    memset(&result, 0xff, sizeof(result));
    bool absent = !app_receive_job_poll(NULL, &result);
    json_free(&input);
    TEST("receive job: invalid requests launch nothing and clear observation") {
        ASSERT(bad_path && bad_kind && bad_input && job == NULL);
        ASSERT(zcl_spawn_launch_count() == before);
        ASSERT(absent && !result.transport_ok && result.stdout_json == NULL);
        ASSERT(app_receive_job_join_free(&job));
        PASS();
    } _test_next:;
    return failures;
}

/* Exercise the real CLI with an isolated, explicitly selected instance.
 * The child must not rediscover a datadir from the inherited RPC port. */
static bool receive_job_instance_child(enum app_receive_job_command command,
    const char *image, const char *dir)
{
    struct json_value input; json_init(&input); json_set_object(&input);
    bool ok = json_push_kv_str(&input, "datadir", dir) &&
        json_push_kv_str(&input, "copy", "missing");
    struct app_receive_job *job = NULL;
    if (ok) ok = app_receive_job_start(image, command, &input, &job) == APP_RECEIVE_JOB_STARTED;
    json_free(&input);
    struct app_receive_job_result result;
    if (ok) ok = app_receive_job_join(job) && app_receive_job_poll(job, &result) &&
        result.evidence.stdout_complete && result.stdout_json &&
        strstr(result.stdout_json, command == APP_RECEIVE_JOB_BUILD ?
            "\"command\":\"app.build\"" : "\"command\":\"app.open\"") &&
        !strstr(result.stdout_json, "no_port_match");
    return app_receive_job_join_free(&job) && ok;
}
static bool receive_job_context_echo(const char *dir, enum chain_network network)
{
    struct json_value input; json_init(&input); json_set_object(&input);
    bool ok = json_push_kv_str(&input, "datadir", dir);
    struct app_receive_job *job = NULL;
    if (ok) ok = app_receive_job_start("/bin/echo", APP_RECEIVE_JOB_OPEN, &input, &job) == APP_RECEIVE_JOB_STARTED;
    json_free(&input);
    struct app_receive_job_result result;
    if (ok) ok = app_receive_job_join(job) && app_receive_job_poll(job, &result) &&
        result.transport_ok && strstr(result.stdout_json, "-rpcport=39461") &&
        (!!strstr(result.stdout_json, "-regtest") == (network == CHAIN_REGTEST)) &&
        (!!strstr(result.stdout_json, "-testnet") == (network == CHAIN_TESTNET));
    return app_receive_job_join_free(&job) && ok;
}
static int test_receive_job_selected_instance(void)
{
    int failures = 0;
    TEST("receive job: actual build and open retain a selected instance") {
        char image[4096], dir[512];
        ASSERT(realpath("build/bin/z23-dev", image));
        ASSERT(test_mkdtemp(dir, sizeof(dir), "receive_job_instance"));
        pid_t pid = fork();
        ASSERT(pid >= 0);
        if (pid == 0) {
            bool ok = setenv("HOME", dir, 1) == 0 && setenv("ZCL_RPCPORT", "39461", 1) == 0;
            for (int n = CHAIN_MAIN; ok && n <= CHAIN_REGTEST; n++) {
                enum chain_network network = (enum chain_network)n;
                (void)zcl_native_command_main("version", NULL, 0, dir, 39461, network, true);
                ok = zcl_native_command_network() == network && receive_job_context_echo(dir, network) &&
                    receive_job_instance_child(APP_RECEIVE_JOB_BUILD, image, dir) &&
                    receive_job_instance_child(APP_RECEIVE_JOB_OPEN, image, dir);
            }
            _exit(ok ? 0 : 1);
        }
        int status = 0;
        ASSERT(waitpid(pid, &status, 0) == pid);
        ASSERT(rmdir(dir) == 0);
        ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        PASS();
    } _test_next:;
    return failures;
}
struct receive_job_observation {
    bool started, joined, polled, released, transport, observed, complete;
    bool literal_args;
    int exit_code;
    size_t bytes;
};
static struct receive_job_observation receive_job_observe(const char *image)
{
    struct receive_job_observation o = {0};
    char dir[512];
    if (!test_mkdtemp(dir, sizeof(dir), "receive_job_echo")) return o;
    struct json_value input; json_init(&input); json_set_object(&input);
    if (!json_push_kv_str(&input, "datadir", dir)) { json_free(&input); (void)rmdir(dir); return o; }
    zcl_native_bridge_ensure_rpc();
    char old_dir[512];
    (void)snprintf(old_dir, sizeof(old_dir), "%s", zcl_native_command_datadir());
    int old_port = zcl_native_command_rpc_port();
    zcl_native_bridge_bind_rpc(dir, 39461);
    struct app_receive_job *job = NULL;
    o.started = app_receive_job_start(image, APP_RECEIVE_JOB_OPEN, &input, &job) == APP_RECEIVE_JOB_STARTED;
    zcl_native_bridge_bind_rpc(old_dir, old_port);
    json_free(&input); /* Worker must own the serialized input already. */
    if (!o.started) { (void)rmdir(dir); return o; }
    struct app_receive_job_result r;
    (void)app_receive_job_poll(job, &r); /* May already be complete; no timing assertion. */
    o.joined = app_receive_job_join(job);
    o.polled = app_receive_job_poll(job, &r);
    if (o.polled) {
        o.transport = r.transport_ok; o.observed = r.evidence.exit_observed;
        o.complete = r.evidence.stdout_complete; o.exit_code = r.evidence.exit_code;
        o.bytes = r.stdout_len;
        char expected[1200];
        int n = snprintf(expected, sizeof(expected), "-datadir=%s -rpcport=39461 app open --input={\"datadir\":\"%s\"} --json\n", dir, dir);
        o.literal_args = n > 0 && (size_t)n < sizeof(expected) && r.stdout_json && !strcmp(r.stdout_json, expected);
    }
    o.released = app_receive_job_join_free(&job) && job == NULL && rmdir(dir) == 0;
    return o;
}
static bool receive_job_lifecycle_observed(const struct receive_job_observation *o)
{
    return o->started && o->joined && o->polled && o->released;
}
static int test_receive_job_observed(void)
{
    int failures = 0;
    struct receive_job_observation failed = receive_job_observe("/usr/bin/false");
    struct receive_job_observation empty = receive_job_observe("/usr/bin/true");
    struct receive_job_observation text = receive_job_observe("/bin/echo");
    TEST("receive job: observed failures and empty stdout cannot pass transport") {
        ASSERT(receive_job_lifecycle_observed(&failed));
        ASSERT(failed.observed && failed.exit_code == 1 && !failed.transport);
        ASSERT(receive_job_lifecycle_observed(&empty));
        ASSERT(empty.observed && empty.exit_code == 0 && empty.complete);
        ASSERT(empty.bytes == 0 && !empty.transport);
        ASSERT(receive_job_lifecycle_observed(&text));
        ASSERT(text.transport && text.literal_args);
        /* Echo is deliberately NOT a JSON result. Parent validation remains
         * mandatory: transport_ok is not native command success. */
        PASS();
    } _test_next:;
    return failures;
}
static int test_receive_job_unknown(void)
{
    int failures = 0;
    struct sigaction old, sa = {.sa_handler = SIG_DFL, .sa_flags = SA_NOCLDWAIT};
    bool installed = sigaction(SIGCHLD, &sa, &old) == 0;
    struct receive_job_observation o = {0};
    if (installed) o = receive_job_observe("/bin/echo");
    bool restored = !installed || sigaction(SIGCHLD, &old, NULL) == 0;
    TEST("receive job: complete stdout with unknown child exit refuses transport") {
        ASSERT(installed && restored);
        ASSERT(receive_job_lifecycle_observed(&o));
        ASSERT(o.complete && o.literal_args && !o.observed && o.exit_code == -1);
        ASSERT(!o.transport);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_platform_arm(void);

static int test_spawn_binary_exact(void)
{
    int failures = 0;
    TEST("spawn: exact binary capture distinguishes NUL, capacity and overflow") {
        const char *argv[] = { "/usr/bin/printf", "A\\000B", NULL };
        unsigned char buf[4] = { 9, 9, 9, 9 };
        struct zcl_spawn_binary_observation out = {0};
        struct zcl_result r = zcl_spawn_capture_binary(argv, buf, 3, 3000, &out);
        ASSERT(r.ok);
        ASSERT(out.output_len == 3 && out.eof && out.exit_observed);
        ASSERT(!out.overflow && !out.timed_out && out.exit_code == 0);
        ASSERT(buf[0] == 'A' && buf[1] == 0 && buf[2] == 'B' && buf[3] == 9);
        r = zcl_spawn_capture_binary(argv, buf, 2, 3000, &out);
        ASSERT(!r.ok && out.overflow && out.output_len == 2);
        PASS();
    } _test_next:;
    return failures;
}

static bool spawn_bounds_observer(const void *bytes, size_t len, void *ctx)
{
    (void)bytes; (void)len; (void)ctx;
    return true;
}

static int test_spawn_binary_argument_bounds(void)
{
    int failures = 0;
    TEST("spawn: binary invalid arguments preserve bytes and clear observations") {
        const char *empty[] = {"", NULL};
        const char *missing[] = {NULL};
        const char *valid[] = {"/usr/bin/printf", "x", NULL};
        const char *const *invalid[] = {NULL, missing, empty};
        unsigned char bytes[2] = {0xa5, 0x5a};
        struct zcl_spawn_binary_observation out;
        struct zcl_spawn_measure measure;
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            bool cancelled = true, refused = true;
            memset(&out, 0xff, sizeof(out));
            ASSERT(!zcl_spawn_capture_binary(invalid[i], bytes, sizeof(bytes), 100, &out).ok);
            ASSERT(out.exit_code == -1 && out.output_len == 0 && !out.exit_observed);
            ASSERT(!zcl_spawn_capture_binary_merged(invalid[i], bytes, sizeof(bytes), 100, &out).ok);
            ASSERT(!zcl_spawn_capture_binary_cancelable_measured(invalid[i], bytes, sizeof(bytes),
                100, NULL, NULL, &cancelled, &out, &measure).ok);
            ASSERT(!cancelled && !measure.launched && out.exit_code == -1);
            ASSERT(!zcl_spawn_capture_binary_observe(invalid[i], bytes, sizeof(bytes), 100,
                NULL, NULL, &cancelled, spawn_bounds_observer, NULL, NULL, &refused, &out, &measure).ok);
            ASSERT(!refused && !measure.launched && out.exit_code == -1);
        }
        ASSERT(!zcl_spawn_capture_binary(valid, bytes, 0, 100, &out).ok);
        ASSERT(!zcl_spawn_capture_binary(valid, NULL, 1, 100, &out).ok);
        ASSERT(!zcl_spawn_capture_binary(valid, bytes, sizeof(bytes), 0, &out).ok);
        ASSERT(!zcl_spawn_capture_binary(valid, bytes, sizeof(bytes), 100, NULL).ok);
        ASSERT(bytes[0] == 0xa5 && bytes[1] == 0x5a);
        PASS();
    } _test_next:;
    return failures;
}

/* Exact bounded capture over the existing POSIX spawn owner. */
static int test_spawn_exact_cancelable(void)
{
    int failures = 0;
    TEST("spawn: exact cancellable capture reports bytes, overflow and owned reap") {
        const char *argv[] = {"/usr/bin/printf", "A\\000B", NULL};
        unsigned char bytes[4] = {9, 9, 9, 9};
        struct zcl_spawn_binary_observation out = {0};
        struct zcl_spawn_measure measure = {0}; bool canceled = false;
        struct zcl_result r = zcl_spawn_capture_binary_cancelable_measured(argv, bytes, 3, 3000,
            NULL, NULL, &canceled, &out, &measure);
        ASSERT(r.ok);
        ASSERT(!canceled && measure.launched && measure.reaped);
        ASSERT(out.output_len == 3 && out.eof && !out.overflow && out.exit_observed);
        ASSERT(bytes[0] == 'A' && bytes[1] == 0 && bytes[2] == 'B' && bytes[3] == 9);
        r = zcl_spawn_capture_binary_cancelable_measured(argv, bytes, 2, 3000,
            NULL, NULL, &canceled, &out, &measure);
        ASSERT(!r.ok && out.overflow && out.output_len == 2 && measure.reaped);
        PASS();
    } _test_next:;
    return failures;
}
struct spawn_observer_fixture {
    struct zcl_spawn_measure *measure;
    int calls;
    bool refuse;
    bool child_running;
    size_t bytes;
    unsigned ends, after_end, acknowledgments; bool ended_before_reap, handshake, signal_failed;
};

static void spawn_observe_end(void *ctx)
{
    struct spawn_observer_fixture *f = ctx;
    f->ends++; f->ended_before_reap = !f->measure->reaped;
}

static bool spawn_observer_ack_ready(const struct spawn_observer_fixture *f)
{
    return f->handshake && ((f->acknowledgments == 0 && f->bytes >= 5) ||
                            (f->acknowledgments == 1 && f->bytes >= 9));
}

static bool spawn_observe_fragment(const void *bytes, size_t len, void *ctx)
{
    struct spawn_observer_fixture *f = ctx;
    siginfo_t info = {0};
    f->calls++;
    if (f->ends) f->after_end++;
    f->bytes += len;
    if (spawn_observer_ack_ready(f)) {
        if (kill((pid_t)f->measure->pid, SIGUSR1) != 0) f->signal_failed = true;
        f->acknowledgments++;
    }
    if (bytes && len && f->measure->pid > 0 &&
        waitid(P_PID, (id_t)f->measure->pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0 &&
        info.si_pid == 0)
        f->child_running = true;
    return !f->refuse;
}

static int test_spawn_observe_fragments(void)
{
    int failures = 0;
    TEST("spawn: observer sees output before exit and refusal reaps child") {
        const char *argv[] = {"/bin/sh", "-c",
            "ack=0; trap 'ack=$((ack+1))' USR1; printf ready; "
            "while [ \"$ack\" -lt 1 ]; do sleep 0.1; done; printf done; "
            "while [ \"$ack\" -lt 2 ]; do sleep 0.1; done", NULL};
        unsigned char bytes[32]; bool canceled = false, refused = false;
        struct zcl_spawn_binary_observation out = {0};
        struct zcl_spawn_measure measure = {0};
        struct spawn_observer_fixture f = {.measure = &measure, .handshake = true};
        struct zcl_result r = zcl_spawn_capture_binary_observe(argv, bytes, sizeof(bytes), 5000,
            NULL, NULL, &canceled, spawn_observe_fragment, spawn_observe_end, &f, &refused, &out, &measure);
        ASSERT(r.ok && !refused && !canceled && measure.reaped && f.child_running);
        ASSERT(f.calls >= 2 && f.bytes == 9 && out.output_len == 9 &&
               f.acknowledgments == 2 && !f.signal_failed);
        ASSERT(f.ends == 1 && f.ended_before_reap && !f.after_end);
        int calls = f.calls;
        struct timespec pause = {.tv_nsec = 50000000};
        (void)nanosleep(&pause, NULL);
        ASSERT(f.calls == calls);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_observer_refusal(void)
{
    int failures = 0;
    TEST("spawn: observer refusal reaps the owned child") {
        const char *argv[] = {"/bin/sh", "-c",
            "ack=0; trap 'ack=$((ack+1))' USR1; printf ready; "
            "while [ \"$ack\" -lt 1 ]; do sleep 0.1; done; printf done; "
            "while [ \"$ack\" -lt 2 ]; do sleep 0.1; done", NULL};
        unsigned char bytes[32]; bool canceled = false, refused = false;
        struct zcl_spawn_binary_observation out = {0};
        struct zcl_spawn_measure measure = {0};
        struct spawn_observer_fixture f = {.measure = &measure, .refuse = true};
        struct zcl_result r = zcl_spawn_capture_binary_observe(argv, bytes, sizeof(bytes), 5000,
            NULL, NULL, &canceled, spawn_observe_fragment, spawn_observe_end, &f, &refused, &out, &measure);
        ASSERT(!r.ok && refused && !canceled && f.child_running && measure.launched && measure.reaped);
        ASSERT(f.ends == 1 && f.ended_before_reap && !f.after_end);
        int status = 0;
        ASSERT(waitpid((pid_t)measure.pid, &status, WNOHANG) == -1 && errno == ECHILD);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_observer_overflow(void)
{
    int failures = 0;
    TEST("spawn: observer overflow ends and reaps a still-live child") {
        const char *argv[] = {"/bin/sh", "-c", "printf 12345; exec sleep 5", NULL};
        unsigned char bytes[4]; bool canceled = false, refused = false;
        struct zcl_spawn_binary_observation out = {0}; struct zcl_spawn_measure measure = {0};
        struct spawn_observer_fixture f = {.measure = &measure};
        struct zcl_result r = zcl_spawn_capture_binary_observe(argv, bytes, sizeof(bytes), 5000,
            NULL, NULL, &canceled, spawn_observe_fragment, spawn_observe_end, &f, &refused, &out, &measure);
        ASSERT(!r.ok && !refused && !canceled && out.overflow && !out.timed_out);
        ASSERT(measure.launched && measure.reaped && f.ends == 1 && f.ended_before_reap && !f.after_end);
        PASS();
    } _test_next:;
    return failures;
}
static int test_spawn_exact_cancel(void)
{
    int failures = 0;
    TEST("spawn: exact cancellable capture stops and reaps its child") {
        const char *argv[] = {"/bin/sh", "-c", "printf started; exec sleep 5", NULL};
        unsigned char bytes[32]; int polls = 0; bool canceled = false;
        struct zcl_spawn_binary_observation out = {0}; struct zcl_spawn_measure measure = {0};
        struct zcl_result r = zcl_spawn_capture_binary_cancelable_measured(argv, bytes, sizeof(bytes), 5000,
            spawn_cancel_after_poll, &polls, &canceled, &out, &measure);
        ASSERT(!r.ok && canceled && measure.launched && measure.reaped);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_binary_large(void)
{
    int failures = 0;
    TEST("spawn: exact binary capture exceeds 64 KiB without losing bytes") {
        static char input[100000];
        static char output[sizeof(input)];
        memset(input, 'Q', sizeof(input) - 1);
        input[sizeof(input) - 1] = '\0';
        const char *argv[] = { "/usr/bin/printf", "%s", input, NULL };
        struct zcl_spawn_binary_observation out = {0};
        struct zcl_result r = zcl_spawn_capture_binary(
            argv, output, sizeof(output) - 1, 5000, &out);
        ASSERT(r.ok);
        ASSERT(out.output_len == sizeof(input) - 1);
        ASSERT(memcmp(input, output, out.output_len) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_binary_refusals(void)
{
    int failures = 0;
    TEST("spawn: exact bytes do not excuse nonzero exit or EOF stall") {
        char buf[8] = {0};
        struct zcl_spawn_binary_observation out = {0};
        const char *bad[] = { "/bin/sh", "-c", "printf valid; exit 7", NULL };
        struct zcl_result r = zcl_spawn_capture_binary(bad, buf, sizeof(buf), 3000, &out);
        ASSERT(!r.ok && out.exit_observed && out.exit_code == 7);
        ASSERT(out.output_len == 5 && out.eof);
        const char *stall[] = { "/bin/sh", "-c", "exec 1>&-; exec sleep 5", NULL };
        r = zcl_spawn_capture_binary(stall, buf, sizeof(buf), 200, &out);
        ASSERT(!r.ok && out.eof && out.timed_out);
        r = zcl_spawn_capture_binary(bad, buf, sizeof(buf), 0, &out);
        ASSERT(!r.ok && out.output_len == 0 && !out.exit_observed);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_binary_unknown_exit(void)
{
    int failures = 0;
    TEST("spawn: exact capture refuses unknown exit under SA_NOCLDWAIT") {
        struct sigaction old = {0};
        struct sigaction sa = { .sa_handler = SIG_DFL, .sa_flags = SA_NOCLDWAIT };
        ASSERT(sigaction(SIGCHLD, NULL, &old) == 0);
        ASSERT(sigaction(SIGCHLD, &sa, NULL) == 0);
        const char *argv[] = { "/usr/bin/printf", "valid", NULL };
        char buf[8];
        struct zcl_spawn_binary_observation out = {0};
        struct zcl_result r = zcl_spawn_capture_binary(argv, buf, sizeof(buf), 3000, &out);
        int restored = sigaction(SIGCHLD, &old, NULL);
        ASSERT(restored == 0);
        ASSERT(!r.ok && !out.exit_observed && out.eof);
        ASSERT(out.output_len == 5);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_binary_empty(void)
{
    int failures = 0;
    TEST("spawn: empty binary stdout preserves payload and excludes stderr") {
        const char *argv[] = { "/bin/sh", "-c", "printf diagnostic >&2", NULL };
        unsigned char buf[2] = { 73, 91 };
        struct zcl_spawn_binary_observation out = {0};
        struct zcl_result r = zcl_spawn_capture_binary(argv, buf, sizeof(buf), 3000, &out);
        ASSERT(r.ok && out.output_len == 0);
        ASSERT(buf[0] == 73 && buf[1] == 91);
        PASS();
    } _test_next:;
    return failures;
}

static int spawn_binary_closed_child(unsigned mask)
{
    for (unsigned fd = 0; fd < 3; ++fd)
        if (mask & (1u << fd)) close((int)fd);
    const char *argv[] = { "/usr/bin/printf", "A\\000B", NULL };
    unsigned char buf[4] = { 0, 0, 0, 93 };
    struct zcl_spawn_binary_observation out = {0};
    struct zcl_result r = zcl_spawn_capture_binary(argv, buf, 3, 3000, &out);
    if (!r.ok || out.output_len != 3) return 1;
    return memcmp(buf, "A\0B", 3) != 0 || buf[3] != 93;
}

static int test_spawn_binary_closed_stdio(void)
{
    int failures = 0;
    TEST("spawn: exact capture works with every closed standard descriptor set") {
        for (unsigned mask = 1; mask < 8; ++mask) {
            pid_t pid = fork();
            ASSERT(pid >= 0);
            if (pid == 0) _exit(spawn_binary_closed_child(mask));
            int status = 0;
            pid_t observed;
            do { observed = waitpid(pid, &status, 0); }
            while (observed < 0 && errno == EINTR);
            ASSERT(observed == pid);
            ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_evidence_streams(void)
{
    int failures = 0;
    TEST("spawn: evidence captures distinct binary tails and original stdout prefix") {
        const char *argv[] = {"/bin/sh", "-c", "printf 'A\\000OUT'; printf 'B\\000ERR' >&2; exit 7", NULL};
        char out[3];
        struct zcl_spawn_evidence evidence;
        int rc = zcl_spawn_capture_evidence(argv, out, sizeof(out), 3000, &evidence);
        ASSERT(rc == 7 && evidence.exit_observed && evidence.exit_code == 7);
        ASSERT(evidence.stdout_truncated && !evidence.timed_out);
        ASSERT(memcmp(out, "A\0", 2) == 0);
        ASSERT(evidence.stdout_len == 5 && memcmp(evidence.stdout_tail, "A\0OUT", 5) == 0);
        ASSERT(evidence.stderr_len == 5 && memcmp(evidence.stderr_tail, "B\0ERR", 5) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_evidence_timeout(void)
{
    int failures = 0;
    TEST("spawn: evidence retains output on timeout") {
        const char *argv[] = {"/bin/sh", "-c", "printf early; printf fault >&2; exec sleep 10", NULL};
        char out[32];
        struct zcl_spawn_evidence evidence;
        int rc = zcl_spawn_capture_evidence(argv, out, sizeof(out), 100, &evidence);
        ASSERT(rc != 0 && evidence.timed_out);
        ASSERT(strcmp(out, "early") == 0);
        ASSERT(evidence.stderr_len == 5 && memcmp(evidence.stderr_tail, "fault", 5) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_evidence_dual_flood(void)
{
    int failures = 0;
    TEST("spawn: evidence drains both pipes beyond capacity") {
        const char *argv[] = {"/bin/sh", "-c",
            "i=0; while [ $i -lt 10000 ]; do printf abcdefghijklmnop; "
            "printf ABCDEFGHIJKLMNOP >&2; i=$((i+1)); done; printf out-end; printf err-end >&2", NULL};
        char out[16];
        struct zcl_spawn_evidence e;
        int rc = zcl_spawn_capture_evidence(argv, out, sizeof(out), 10000, &e);
        ASSERT(rc == 0 && e.exit_observed && !e.timed_out);
        ASSERT(e.stdout_observed > 65536 && e.stderr_observed > 65536);
        ASSERT(e.stdout_len >= 7 && memcmp(e.stdout_tail + e.stdout_len - 7, "out-end", 7) == 0);
        ASSERT(e.stderr_len >= 7 && memcmp(e.stderr_tail + e.stderr_len - 7, "err-end", 7) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_evidence_flood_timeout(void)
{
    int failures = 0;
    TEST("spawn: continuous dual output cannot defeat timeout") {
        const char *argv[] = {"/bin/sh", "-c", "while :; do printf 1234567890; printf abcdefghij >&2; done", NULL};
        char out[16];
        struct zcl_spawn_evidence e;
        int rc = zcl_spawn_capture_evidence(argv, out, sizeof(out), 100, &e);
        ASSERT(rc != 0 && e.timed_out && e.exit_observed);
        ASSERT(e.stdout_observed > 0 && e.stderr_observed > 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_evidence_unknown_status(void)
{
    int failures = 0;
    TEST("spawn: auto-reaped child status stays unobserved") {
        struct sigaction old, sa = {.sa_handler = SIG_DFL, .sa_flags = SA_NOCLDWAIT};
        ASSERT(sigaction(SIGCHLD, NULL, &old) == 0);
        ASSERT(sigaction(SIGCHLD, &sa, NULL) == 0);
        const char *argv[] = {"/bin/sh", "-c", "printf visible; exit 7", NULL};
        char out[32]; struct zcl_spawn_evidence e;
        (void)zcl_spawn_capture_evidence(argv, out, sizeof(out), 3000, &e);
        int restored = sigaction(SIGCHLD, &old, NULL);
        ASSERT(restored == 0);
        ASSERT(!e.exit_observed && e.exit_code == -1);
        ASSERT(strcmp(out, "visible") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static void spawn_evidence_exit_barrier(int pid, int phase, void *context)
{
    bool *observed = context;
    if (phase == 0) {
        siginfo_t info = {0};
        int64_t deadline = platform_time_monotonic_ms() + 2000;
        while (platform_time_monotonic_ms() < deadline) {
            int rc = waitid(P_PID, (id_t)pid, &info, WEXITED | WNOWAIT | WNOHANG);
            if (rc == 0 && info.si_pid == pid) { *observed = true; break; }
            if (rc < 0 && errno != EINTR) break;
            nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
        }
        return;
    }
    int64_t until = platform_time_monotonic_ms() + 35;
    while (platform_time_monotonic_ms() < until)
        nanosleep(&(struct timespec){.tv_nsec = 1000000}, NULL);
}

#if defined(__linux__)
struct spawn_prefork_probe { int checked, inherited, errors; };
static int spawn_prefork_wait(pid_t child, int64_t deadline, int *status)
{
    for (;;) {
        pid_t rc = waitpid(child, status, WNOHANG);
        if (rc == child) return 0;
        if (rc < 0 && errno != EINTR) return -1;
        int64_t now = platform_time_monotonic_ms();
        if (now <= 0 || now >= deadline) break;
        (void)poll(NULL, 0, 10);
    }
    (void)kill(child, SIGKILL);
    while (waitpid(child, status, 0) < 0 && errno == EINTR) {}
    return -1;
}
static ssize_t spawn_prefork_read(int fd, char *out, size_t cap, int64_t deadline)
{
    struct pollfd p = {.fd = fd, .events = POLLIN};
    for (;;) {
        int64_t now = platform_time_monotonic_ms();
        if (now <= 0 || now >= deadline) return -1;
        int rc = poll(&p, 1, (int)(deadline - now));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0) return -1;
        ssize_t n = read(fd, out, cap);
        if (n < 0 && errno == EINTR) continue;
        return n;
    }
}
static ssize_t spawn_prefork_exec_read(const char *path, char *actual, size_t cap)
{
    int output[2];
    if (pipe(output) != 0) return -1;
    int64_t started = platform_time_monotonic_ms();
    if (started <= 0) { close(output[0]); close(output[1]); return -1; }
    pid_t child = fork();
    if (child == 0) {
        close(output[0]);
        if (dup2(output[1], STDOUT_FILENO) < 0) _exit(127);
        close(output[1]);
        execl("/usr/bin/readlink", "readlink", path, (char *)NULL);
        _exit(127);
    }
    close(output[1]);
    if (child < 0) { close(output[0]); return -1; }
    int64_t deadline = started + 2000;
    ssize_t got = spawn_prefork_read(output[0], actual, cap, deadline);
    close(output[0]);
    int status = 0;
    if (spawn_prefork_wait(child, deadline, &status) != 0 || got < 0 || !WIFEXITED(status)) return -1;
    if (WEXITSTATUS(status) == 1 && got == 0) return 0;
    return WEXITSTATUS(status) == 0 ? got : -1;
}
static int spawn_prefork_exec_match(int fd)
{
    char path[64], expected[128], actual[128];
    if (snprintf(path, sizeof path, "/proc/self/fd/%d", fd) >= (int)sizeof path)
        return -1;
    ssize_t n = readlink(path, expected, sizeof expected - 1);
    if (n <= 0 || n >= (ssize_t)sizeof expected - 1) return -1;
    expected[n] = '\0';
    ssize_t got = spawn_prefork_exec_read(path, actual, sizeof actual - 1);
    if (got == 0) return 0;
    if (got < 0 || got >= (ssize_t)sizeof actual - 1) return -1;
    if (actual[got - 1] != '\n') return -1;
    actual[got - 1] = '\0';
    return strcmp(actual, expected) == 0 ? 1 : 0;
}
static void spawn_prefork_inspect(const int *fds, size_t count, void *context)
{
    struct spawn_prefork_probe *p = context;
    struct sigaction saved, normal = {.sa_handler = SIG_DFL};
    bool anchored = count > 4 && fds[4] >= 0;
    if (anchored && (sigaction(SIGCHLD, NULL, &saved) != 0 ||
                     sigaction(SIGCHLD, &normal, NULL) != 0)) { p->errors++; return; }
    for (size_t i = 0; i < count; i++) {
        if (fds[i] < 0) continue;
        int match = spawn_prefork_exec_match(fds[i]);
        if (match < 0) { p->errors++; continue; }
        p->checked++;
        if (match) p->inherited++;
    }
    if (anchored && sigaction(SIGCHLD, &saved, NULL) != 0) p->errors++;
}

static bool spawn_prefork_evidence_ok(int rc, const struct zcl_spawn_evidence *e,
                                     const char *out, bool anchored)
{
    /* Legacy capture returns zero for ECHILD; evidence must still say unknown. */
    bool status_ok = rc == 0 && e->exit_observed == !anchored &&
        e->exit_code == (anchored ? -1 : 0);
    return status_ok && e->stdout_complete && e->stderr_complete && !strcmp(out, "OUT") &&
        e->stdout_len == 3 && !memcmp(e->stdout_tail, "OUT", 3) &&
        e->stderr_len == 3 && !memcmp(e->stderr_tail, "ERR", 3);
}
static bool spawn_prefork_case(int mask, bool anchored)
{
    struct sigaction saved, no_wait = {.sa_handler = SIG_DFL, .sa_flags = SA_NOCLDWAIT};
    if (anchored && (sigaction(SIGCHLD, NULL, &saved) != 0 ||
                     sigaction(SIGCHLD, &no_wait, NULL) != 0)) return false;
    if (mask & 1) close(STDOUT_FILENO);
    if (mask & 2) close(STDERR_FILENO);
    struct spawn_prefork_probe p = {0};
    struct zcl_spawn_evidence e; char out[64];
    const char *argv[] = {"/bin/sh", "-c", "printf OUT; printf ERR >&2", NULL};
    zcl_spawn_evidence_test_prefork(spawn_prefork_inspect, &p);
    int rc = zcl_spawn_capture_evidence(argv, out, sizeof out, 3000, &e);
    zcl_spawn_evidence_test_prefork(NULL, NULL);
    bool restored = !anchored || sigaction(SIGCHLD, &saved, NULL) == 0;
    return restored && p.checked == (anchored ? 10 : 4) && !p.errors && !p.inherited &&
        spawn_prefork_evidence_ok(rc, &e, out, anchored);
}

static bool spawn_prefork_isolated(int mask, bool anchored)
{
    pid_t child = fork();
    if (child == 0) _exit(spawn_prefork_case(mask, anchored) ? 0 : 1);
    if (child < 0) return false;
    int status = 0; pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int test_spawn_evidence_prefork_descriptors(void)
{
    int failures = 0;
    TEST("spawn: concurrent exec cannot inherit evidence capture pipes") {
        ASSERT(spawn_prefork_isolated(0, false));
        ASSERT(spawn_prefork_isolated(0, true));
        ASSERT(spawn_prefork_isolated(1, false));
        ASSERT(spawn_prefork_isolated(2, false));
        ASSERT(spawn_prefork_isolated(3, false));
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int test_spawn_evidence_exited_buffer(void)
{
    int failures = 0;
    TEST("spawn: buffered tails survive a paused parent after child exit") {
        const char *argv[] = {"/bin/sh", "-c",
            "head -c 5000 /dev/zero; printf OUT-END; "
            "head -c 5000 /dev/zero >&2; printf ERR-END >&2", NULL};
        char out[32]; struct zcl_spawn_evidence e; bool observed = false;
        zcl_spawn_evidence_test_hook(spawn_evidence_exit_barrier, &observed);
        int rc = zcl_spawn_capture_evidence(argv, out, sizeof(out), 3000, &e);
        zcl_spawn_evidence_test_hook(NULL, NULL);
        ASSERT(observed && rc == 0 && e.exit_observed);
        ASSERT(e.stdout_complete && e.stderr_complete);
        ASSERT(e.stdout_len >= 7 && memcmp(e.stdout_tail + e.stdout_len - 7, "OUT-END", 7) == 0);
        ASSERT(e.stderr_len >= 7 && memcmp(e.stderr_tail + e.stderr_len - 7, "ERR-END", 7) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_evidence_io_failure(void)
{
    int failures = 0;
    TEST("spawn: evidence I/O failure refuses and reaps one child") {
        const char *argv[] = {"/bin/sh", "-c", "printf '%s\\n' $$; exec sleep 30", NULL};
        char out[32]; struct zcl_spawn_evidence e;
        uint64_t before = zcl_spawn_thread_launch_count();
        zcl_spawn_evidence_test_fail_io(true);
        int rc = zcl_spawn_capture_evidence(argv, out, sizeof(out), 3000, &e);
        zcl_spawn_evidence_test_fail_io(false);
        char *end = NULL;
        long pid = strtol(out, &end, 10);
        ASSERT(rc == -1 && e.exit_observed);
        ASSERT(!e.stdout_complete && !e.stderr_complete);
        ASSERT(zcl_spawn_thread_launch_count() == before + 1);
        ASSERT(pid > 0 && end && *end == '\n');
        int status;
        ASSERT(waitpid((pid_t)pid, &status, WNOHANG) == -1 && errno == ECHILD);
        PASS();
    } _test_next:;
    return failures;
}

static int test_spawn_platform_arm(void)
{
    int failures = 0;
    printf("\n=== Spawn Tests ===\n");

    failures += test_spawn_detached_writes_log_no_zombie();
    failures += test_spawn_detached_delivers_private_stdin();
    failures += test_spawn_capture_echo();
    failures += test_spawn_capture_drops_z23_output();
#if defined(__linux__)
    failures += test_spawn_capture_pinned_fd();
#endif
    failures += test_spawn_capture_timeout_kills();
    failures += test_spawn_capture_eof_remains_bounded();
    failures += test_spawn_capture_inherited_pipe_exits_promptly();
    failures += test_spawn_capture_inherited_pipe_writing();
    failures += test_spawn_capture_cancel_kills();
    failures += test_spawn_exact_cancelable();
    failures += test_spawn_observe_fragments();
    failures += test_spawn_observer_refusal();
    failures += test_spawn_observer_overflow();
    failures += test_spawn_exact_cancel();
    failures += test_spawn_capture_echild_tolerant();
    failures += test_spawn_capture_echild_inherited_writer();
    failures += test_spawn_capture_truncates_oversized();
    failures += test_spawn_capture_real_exit_code();
    failures += test_spawn_pty_capture_observes_terminal();
    failures += test_spawn_binary_exact();
    failures += test_spawn_binary_argument_bounds();
    failures += test_spawn_binary_large();
    failures += test_spawn_binary_refusals();
    failures += test_spawn_binary_unknown_exit();
    failures += test_spawn_binary_empty();
    failures += test_spawn_binary_closed_stdio();
    failures += test_spawn_evidence_streams();
    failures += test_spawn_evidence_timeout();
    failures += test_spawn_evidence_dual_flood();
    failures += test_spawn_evidence_flood_timeout();
    failures += test_spawn_evidence_unknown_status();
    failures += test_spawn_evidence_exited_buffer();
#if defined(__linux__)
    failures += test_spawn_evidence_prefork_descriptors();
#endif
    failures += test_spawn_evidence_io_failure();
    failures += test_receive_job_invalid();
    failures += test_receive_job_selected_instance();
    failures += test_receive_job_observed();
    failures += test_receive_job_unknown();
    failures += test_spawn_capture_in_dir();
    failures += test_spawn_capture_in_dir_fails_closed();

    printf("Spawn: %d failures\n", failures);
    return failures;
}
#else  /* _WIN32 */
/* Windows has no fork()/waitpid process model; this group's zcl_spawn_detached POSIX process-model fixture (/bin/echo, waitpid ECHILD)
 * cannot run here. Skipped loudly rather than faked. */
static int test_spawn_platform_arm(void)
{
    printf("spawn: SKIP (Windows): zcl_spawn_detached POSIX process-model fixture (/bin/echo, waitpid ECHILD)\n");
    return 0;
}
#endif

int test_spawn(void)
{
    return test_spawn_platform_arm();
}

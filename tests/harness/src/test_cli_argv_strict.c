/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_cli_argv_strict — a double-dash typo of an operator-target flag
 * (`z23 --rpcport=39071 status`, no `-datadir=`) must not make
 * is_cli_mode() bail out at the unrecognized token: that shape falls through
 * main()'s dispatch into a full node boot against the DEFAULT datadir (the
 * protected live node's directory).
 *
 * Proves, against the REAL built binary (as in test_cli_auth_robust.c /
 * test_importblockindex_cli_dispatch.c):
 *
 *   1. CLI-client mode (a typed command word present) HARD REFUSES any
 *      malformed operator-target flag (double-dash typo, or a bare flag
 *      missing its "=value"), regardless of its position relative to the
 *      command word.
 *   2. Daemon mode (no command word at all) stays TOLERANT for backward
 *      compatibility, but the identical typo now gets a WARN naming the
 *      exact single-dash correction instead of a bare "ignored" notice.
 *   3. Bare `status` with NO flags at all still works — it intentionally
 *      targets the default local node and must never be refused.
 *   4. Legitimate native-command param conventions (`--next`, `--input=`,
 *      etc.) are NOT operator-target flags and must keep working
 *      unexamined — the strict validator is deliberately narrow.
 *
 * Isolation: every case sets HOME to a private /tmp fixture with
 * ZCL_CLI_TEST_NO_SERVICE_LOOKUP=1 so default-datadir resolution and the
 * systemctl service lookup never touch the real datadir/service; the one
 * daemon-mode case that boots targets a throwaway datadir and a freshly
 * reserved port (never 39070-39073) and is killed within ~2s.
 *
 * Skips (does not fail) if build/bin/zclassic23 is missing or stale vs the
 * source files that define this behavior — matching the guard pattern in
 * the sibling CLI dispatch tests.
 *
 * make t ONLY=cli_argv_strict
 */

#include "test/test_core.h"
#include "kernel/command_registry.h"
#include "platform/socket_compat.h"
#include "platform/directory_compat.h"
#include "config/cli_lane_defaults.h"
#include "util/spawn.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <dirent.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/wait.h>
#endif
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define CAS_BIN "build/bin/zclassic23"
#define CAS_DEV_BIN "build/bin/z23-dev"
#define CAS_STANDALONE_BIN "build/bin/zclassic-cli"

static bool cas_file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static long cas_file_mtime(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (long)st.st_mtime;
}

/* Witness sources for the behavior this group exercises: is_cli_mode()'s
 * full-argv scan, cli_main()'s strict validator, and the shared flag-
 * classification policy. */
static const char *const cas_stale_witnesses[] = {
    "engine/entry/main.c",
    "engine/entry/main_research.c",
    "engine/entry/main_cli_modes.c",
    "engine/entry/main_cli_dispatch.c",
    "engine/entry/main_cli_modes_repair_utxos.c",
    "platform/modules/util/include/util/parse_num.h",
    "engine/composition/include/config/cli_lane_defaults.h",
    "engine/composition/src/args.c",
    "engine/composition/include/config/args.h",
    "engine/composition/include/config/boot.h",
    "engine/composition/src/boot_p2p_listen.c",
    "engine/composition/src/boot_services.c",
    "platform/modules/platform/include/platform/socket_compat.h",
    "engine/composition/commands/apps.def",
    "tools/command/native_command.c",
    "engine/controllers/src/transaction_type_catalog.c",
    "engine/controllers/include/controllers/transaction_types.def",
    NULL,
};

static bool cas_bin_is_fresh(const char **stale_path_out)
{
    long bin_mt = cas_file_mtime(CAS_BIN);
    if (bin_mt < 0) return false;
    for (size_t i = 0; cas_stale_witnesses[i]; i++) {
        long src_mt = cas_file_mtime(cas_stale_witnesses[i]);
        if (src_mt < 0) continue;
        if (src_mt > bin_mt) {
            if (stale_path_out) *stale_path_out = cas_stale_witnesses[i];
            return false;
        }
    }
    return true;
}

static void cas_mkdir_p(const char *path)
{
    if (mkdir(path, 0700) != 0 && errno != EEXIST)
        fprintf(stderr, "cas_mkdir_p: mkdir(%s) failed: %s\n",
                path, strerror(errno));
}

static bool cas_contains(const char *hay, const char *needle)
{
    return hay && needle && strstr(hay, needle) != NULL;
}

/* Bind to port 0, read back the OS-assigned free port, close. Same idiom as
 * test_cli_auth_robust.c's car_reserve_port() / test_cookie_rotation.c. */
static uint16_t cas_reserve_port_once(void)
{
    platform_socket_t fd = platform_socket_open(AF_INET, SOCK_STREAM, 0,
                                                true, false);
    if (fd == PLATFORM_SOCKET_INVALID) return 0;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    uint16_t port = 0;
    if (platform_socket_bind(fd, (struct sockaddr *)&addr,
                             sizeof(addr)) == 0) {
        size_t len = sizeof(addr);
        if (platform_socket_local_address(fd, (struct sockaddr *)&addr,
                                          &len) == 0)
            port = ntohs(addr.sin_port);
    }
    platform_socket_close(fd);
    /* Never the live serve/soak/test lane ports (39070-39073) even if the
     * OS ephemeral range somehow handed one back. */
    if (port >= 39070 && port <= 39073)
        return 0;
    return port;
}

/* A transient bind failure under a loaded pool must not read as "no port":
 * retry a bounded number of times (each attempt asks the OS for a fresh
 * ephemeral port) before giving up. */
static uint16_t cas_reserve_port(void)
{
    for (int attempt = 0; attempt < 16; attempt++) {
        uint16_t port = cas_reserve_port_once();
        if (port != 0) return port;
    }
    return 0;
}

/* Minimal envp: HOME=<home>, a fixed PATH, ZCL_CLI_TEST_NO_SERVICE_LOOKUP=1
 * (see file header) so the CLI's systemctl-based default-service lookup
 * never resolves to this project's real z23-node.service. Static scratch
 * — not reentrant, fine for this single-threaded test group. */
static char cas_env_home[PATH_MAX + 8];
static char *cas_envp[5];
/* Per-fixture overrides: binary to exec (default CAS_BIN) and one extra
 * NAME=value environment entry. Reset by each fixture that sets them. */
static const char *cas_exec_path = NULL;
/* Opt in only for explicitly reviewed public synthetic output. */
static bool cas_capture_safe_note;
static char cas_extra_env[PATH_MAX + 32];
/* When set, the child PATH is only the fixture bin directory and the
 * systemctl-disable variable is absent, so a lookup really execs. */
static int cas_service_watch;
static char cas_service_path[PATH_MAX + 8];

static const char *cas_exec_target(void)
{
    return cas_exec_path ? cas_exec_path : CAS_BIN;
}

static char *const *cas_build_envp(const char *home)
{
    snprintf(cas_env_home, sizeof(cas_env_home), "HOME=%s", home);
    cas_envp[0] = cas_env_home;
    if (cas_service_watch) {
        cas_envp[1] = cas_service_path;
        cas_envp[2] = NULL;
        return cas_envp;
    }
    cas_envp[1] = (char *)"PATH=/usr/bin:/bin:/usr/local/bin";
    cas_envp[2] = (char *)"ZCL_CLI_TEST_NO_SERVICE_LOOKUP=1";
    cas_envp[3] = cas_extra_env[0] ? cas_extra_env : NULL;
    cas_envp[4] = NULL;
    return cas_envp;
}

/* Fork/exec CAS_BIN with a caller-built argv, capture combined stdout+
 * stderr (truncated, non-blocking drain), and wait for it to EXIT on its
 * own. For CLI-client-mode cases only — cli_main() always returns. Same
 * shape as test_cli_auth_robust.c's car_run / test_importblockindex_cli_
 * dispatch.c's icd_run. */
static int cas_run(char *const argv[], const char *home, char *out,
                   size_t cap)
{
#if defined(_WIN32)
    /* No fork on this lane: the CreateProcess+pipe analogue returns the
     * child's exit code directly. */
    if (cas_capture_safe_note)
        return test_spawn_capture_env_public((const char *const *)argv,
                                             (const char *const *)cas_build_envp(home), out, cap);
    return test_spawn_capture_env((const char *const *)argv,
                                  (const char *const *)cas_build_envp(home), out, cap);
#else
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        test_note("cli child rc=-1 launched=0 observed=0 reason=pipe");
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        test_note("cli child rc=-1 launched=0 observed=0 reason=fork");
        return -1;
    }
    if (pid == 0) {
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[0]);
        close(pipefd[1]);
        execve(cas_exec_target(), argv,
               cas_build_envp(home));
        _exit(127);
    }
    close(pipefd[1]);
    size_t pos = 0;
    struct test_child_merged capture = {0};
    char buf[4096];
    ssize_t r;
    while ((r = read(pipefd[0], buf, sizeof(buf))) > 0) {
        test_child_merged_add(&capture, buf, (size_t)r);
        size_t take = (size_t)r;
        size_t room = (pos + 1 < cap) ? (cap - 1 - pos) : 0;
        if (take > room) take = room;
        if (take > 0) { memcpy(out + pos, buf, take); pos += take; }
    }
    out[pos < cap ? pos : cap - 1] = 0;
    close(pipefd[0]);

    int status = 0;
    bool observed = waitpid(pid, &status, 0) == pid;
    int rc = !observed ? -1 : WIFEXITED(status) ? WEXITSTATUS(status) :
             WIFSIGNALED(status) ? -100 - WTERMSIG(status) : -1;
    test_note("cli child rc=%d observed=%d eof=%d read_error=%d signal=%d truncated=%d",
              rc, observed, r == 0, r < 0, observed && WIFSIGNALED(status) ? WTERMSIG(status) : 0,
              capture.observed > pos);
    test_child_merged_note(&capture, cas_capture_safe_note);
    return rc;
#endif
}

/* Return the monotonic clock in milliseconds. Used only to bound how long the
 * daemon-mode capture below is willing to wait — never to assert on. */
static long cas_now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;  // platform-ok:test-capture-deadline-bounds-a-wait-never-an-assertion
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

#if !defined(_WIN32)
/* Milliseconds left before the deadline, clamped to at most 50 (0 = past). */
static int cas_daemon_wait_ms(long deadline)
{
    long remaining = deadline - cas_now_ms();
    if (remaining <= 0) return 0;
    if (remaining > 50) remaining = 50;
    return (int)remaining;
}

/* Poll fd for up to wait_ms: 1 = readable, 0 = hang-up/error, -1 = timeout. */
static int cas_daemon_poll_readable(int fd, int wait_ms, bool *poll_error)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    int pr = poll(&pfd, 1, wait_ms);
    if (pr > 0) {
        if (pfd.revents & POLLNVAL) *poll_error = true;
        if (pfd.revents & POLLIN) return 1;
        if (pfd.revents & POLLERR) *poll_error = true;
        if (pfd.revents & (POLLHUP | POLLERR)) return 0;
    }
    if (pr < 0 && errno != EINTR) *poll_error = true;
    return -1;
}

/* Read one chunk from fd into out; 1 = all needles now present, 0 = EOF,
 * -1 = keep waiting. */
static int cas_daemon_read_chunk(int fd, char *out, size_t cap, size_t *pos,
                                 const char *const *needles, struct test_child_merged *capture,
                                 bool *read_error)
{
    char buf[4096];
    ssize_t r = read(fd, buf, sizeof(buf));
    if (r > 0) {
        test_child_merged_add(capture, buf, (size_t)r);
        size_t take = (size_t)r;
        size_t room = (*pos + 1 < cap) ? (cap - 1 - *pos) : 0;
        if (take > room) take = room;
        if (take > 0) {
            memcpy(out + *pos, buf, take);
            *pos += take;
            out[*pos] = 0;
        }
        return test_out_has_all_needles(out, needles) ? 1 : -1;
    } else if (r == 0) {
        return 0; /* child exited before printing everything */
    }
    if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) *read_error = true;
    return -1;
}

static void cas_daemon_note(const char *stop, bool eof, bool observed, int killed,
                            int status, bool read_error, bool poll_error, bool truncated)
{
    bool exit_known = observed && WIFEXITED(status);
    int exit_code = exit_known ? WEXITSTATUS(status) : -1;
    int sig = observed && WIFSIGNALED(status) ? WTERMSIG(status) : 0;
    test_note("cli daemon stop=%s eof=%d observed=%d killed=%d exit=%d exit_known=%d signal=%d read_error=%d poll_error=%d truncated=%d",
              stop, eof, observed, killed == 0, exit_code, exit_known, sig,
              read_error, poll_error, truncated);
}
#endif

/* Fork/exec a DAEMON-mode invocation (never exits on its own), accumulate its
 * combined stdout+stderr until EVERY string in `needles` is present (or the
 * deadline passes / the child hangs up), then SIGKILL it regardless and reap
 * it. Returns true iff all needles appeared. Only used for the one
 * genuinely-boots case in this file.
 *
 * Reads until EVERY needle is present: a read boundary can fall inside the
 * warning line under load, so stopping at the first match is flaky. The
 * deadline is real elapsed time, not a per-iteration count. */
static bool cas_run_daemon_wait_for(char *const argv[], const char *home,
                                    const char *const *needles, int max_ms,
                                    char *out, size_t cap)
{
#if defined(_WIN32)
    /* PeekNamedPipe-drained spawn + TerminateProcess analogue (no fork, no
     * poll-on-pipe, no SIGKILL on this lane). */
    return test_spawn_capture_kill((const char *const *)argv,
                                   (const char *const *)cas_build_envp(home),
                                   needles, max_ms, out, cap);
#else
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        test_note("cli daemon launched=0 observed=0 reason=pipe");
        return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        test_note("cli daemon launched=0 observed=0 reason=fork");
        return false;
    }
    if (pid == 0) {
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[0]);
        close(pipefd[1]);
        execve(cas_exec_target(), argv,
               cas_build_envp(home));
        _exit(127);
    }
    close(pipefd[1]);

    int flags = fcntl(pipefd[0], F_GETFL, 0);
    fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);

    size_t pos = 0;
    struct test_child_merged capture = {0};
    out[0] = 0;
    bool found = false;
    const char *stop = "hangup";
    bool eof = false, read_error = false, poll_error = false;
    const long deadline = cas_now_ms() + max_ms;
    for (;;) {
        int wait = cas_daemon_wait_ms(deadline);
        if (wait == 0) { stop = "timeout"; break; }
        int ev = cas_daemon_poll_readable(pipefd[0], wait, &poll_error);
        if (ev == 1) {
            int st = cas_daemon_read_chunk(pipefd[0], out, cap, &pos,
                                           needles, &capture, &read_error);
            if (st == 1) { found = true; stop = "needle"; break; }
            if (st == 0) { eof = true; break; }
        } else if (ev == 0) {
            break;
        }
    }
    out[pos < cap ? pos : cap - 1] = 0;

    int killed = kill(pid, SIGKILL);
    int status = 0;
    bool observed = waitpid(pid, &status, 0) == pid;
    close(pipefd[0]);
    cas_daemon_note(stop, eof, observed, killed, status, read_error, poll_error,
                    capture.observed > pos);
    test_child_merged_note(&capture, cas_capture_safe_note);
    if (found) return true;
    return test_out_has_all_needles(out, needles);
#endif
}

/* A systemctl that only records that it ran. The boot command must not
 * exec it; a command that still needs the user unit must. */
static int cas_write_systemctl(const char *dir, const char *log_path)
{
    char path[PATH_MAX];
    FILE *f;
    int n = snprintf(path, sizeof(path), "%s/systemctl", dir);
    if (n < 0 || (size_t)n >= sizeof(path)) return -1;
    f = fopen(path, "w");
    if (!f) return -1;
    if (fprintf(f, "#!/bin/sh\nprintf '%%s\\n' \"$*\" >> '%s'\nexit 0\n",
                log_path) < 0) {
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) return -1;
    if (chmod(path, 0700) != 0) return -1;
    return 0;
}

static bool cas_dev_bin_fresh(void)
{
    long bin_mt = cas_file_mtime(CAS_DEV_BIN);
    long cli_mt = cas_file_mtime("engine/entry/main_cli_modes.c");
    long pol_mt = cas_file_mtime(
        "engine/composition/include/config/cli_lane_defaults.h");
    if (bin_mt < 0) return false;
    if (cli_mt > bin_mt) return false;
    if (pol_mt > bin_mt) return false;
    return true;
}

static int cas_test_machine_boot_skips_service(void)
{
#if defined(_WIN32)
    return 0;
#else
    int failures = 0;
    TEST("local lab and guest boot skip systemctl; status resolves the unit") {
        const char *boot_params[] = {"app", "machine", "boot", "--input=x"};
        const char *land_params[] = {"land", "status"};
        const char *lab_params[] = {"run", "missing.c"};
        char home[PATH_MAX];
        char bin[PATH_MAX];
        char log[PATH_MAX];
        char out[16384];
        char status_out[8192];
        char *boot_argv[] = {
            (char *)CAS_DEV_BIN, (char *)"dev", (char *)"app",
            (char *)"machine", (char *)"boot",
            (char *)"--input={\"kernel\":\"tests/fixtures/rvmachine/tiny.bin\",\"max_instr\":100000}",
            NULL,
        };
        char *status_argv[] = {
            (char *)CAS_DEV_BIN, (char *)"status", NULL,
        };
        char *lab_argv[] = {
            (char *)CAS_DEV_BIN, (char *)"lab", (char *)"run", NULL,
        };
        int rc;
        ASSERT(zcl_cli_skips_service_lookup("dev", boot_params, 4));
        ASSERT(!zcl_cli_skips_service_lookup("dev", land_params, 2));
        ASSERT(!zcl_cli_skips_service_lookup("status", boot_params, 4));
        ASSERT(!zcl_cli_skips_service_lookup(NULL, boot_params, 4));
        ASSERT(zcl_cli_skips_service_lookup("lab", lab_params, 2));
        ASSERT(zcl_cli_skips_service_lookup("lab.run", NULL, 0));
        ASSERT(zcl_cli_skips_service_lookup("lab.test", NULL, 0));
        ASSERT(zcl_cli_skips_service_lookup("lab.check", NULL, 0));
        ASSERT(zcl_cli_skips_service_lookup("lab.show", NULL, 0));
        ASSERT(!zcl_cli_skips_service_lookup("lab.promote", NULL, 0));
        ASSERT(zcl_cli_service_lookup_blocked("status", boot_params, 4)
               == (getenv("ZCL_CLI_TEST_NO_SERVICE_LOOKUP") != NULL));
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_boot_svc", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);
        ASSERT(snprintf(bin, sizeof(bin), "%s/bin", home) > 0);
        cas_mkdir_p(bin);
        ASSERT(snprintf(log, sizeof(log), "%s/systemctl.log", home) > 0);
        unlink(log);
        ASSERT(cas_write_systemctl(bin, log) == 0);
        ASSERT(snprintf(cas_service_path, sizeof(cas_service_path),
                        "PATH=%s", bin) > 0);
        cas_service_watch = 1;
        cas_exec_path = CAS_DEV_BIN;
        memset(out, 0, sizeof(out));
        rc = cas_run(boot_argv, home, out, sizeof(out));
        ASSERT_EQ(rc, 0);
        ASSERT(cas_contains(out, "\"retired\":279"));
        ASSERT(!cas_file_exists(log));
        memset(out, 0, sizeof(out));
        rc = cas_run(lab_argv, home, out, sizeof(out));
        ASSERT(rc != 0);
        ASSERT(cas_contains(out, "lab.run"));
        ASSERT(!cas_file_exists(log));
        memset(status_out, 0, sizeof(status_out));
        (void)cas_run(status_argv, home, status_out, sizeof(status_out));
        ASSERT(cas_file_exists(log));
        cas_service_watch = 0;
        cas_exec_path = NULL;
        PASS();
    } _test_next:;
    cas_service_watch = 0;
    cas_exec_path = NULL;
    return failures;
#endif
}

/* ── test cases ───────────────────────────────────────────────────── */

static int cas_test_observed_incident_refuses(void)
{
    int failures = 0;
    TEST("CLI-client argv: the exact observed incident "
         "`--port=39071 status` (double-dash typo, no -datadir=) is "
         "HARD REFUSED — never falls through to a node boot") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_incident", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char *argv[] = {
            (char *)CAS_BIN, (char *)"--port=39071", (char *)"status",
            NULL,
        };
        char out[8192] = {0};
        cas_capture_safe_note = true; /* fixed public typo, refused before routing */
        int rc = cas_run(argv, home, out, sizeof(out));
        cas_capture_safe_note = false;

        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "error=UNRECOGNIZED_FLAG"));
        ASSERT(cas_contains(out, "--port=39071"));
        ASSERT(cas_contains(out, "-port=PORT"));
        ASSERT(cas_contains(out, "-datadir=DIR"));
        /* The core safety property: no node boot ever started. */
        ASSERT(!cas_contains(out, "starting (datadir="));
        ASSERT(!cas_contains(out, "Chain tip:"));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_double_dash_datadir_refuses(void)
{
    int failures = 0;
    TEST("CLI-client argv: a value-less `--datadir status` is refused with "
         "the exact -datadir=DIR correction") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_ddatadir", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char *argv[] = {
            (char *)CAS_BIN, (char *)"--datadir", (char *)"status", NULL,
        };
        char out[8192] = {0};
        int rc = cas_run(argv, home, out, sizeof(out));

        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "error=UNRECOGNIZED_FLAG"));
        ASSERT(cas_contains(out, "-datadir=DIR"));
        ASSERT(!cas_contains(out, "starting (datadir="));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_double_dash_targets_accepted(void)
{
    int failures = 0;
    TEST("CLI-client argv: `--datadir=DIR --rpcport=N` mean exactly "
         "`-datadir=DIR -rpcport=N`") {
        char home[PATH_MAX], datadir[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_ddok", "home");
        test_fmt_tmpdir(datadir, sizeof(datadir), "zcl_cas_ddok", "dd");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);
        cas_mkdir_p(datadir);

        char double_dd[PATH_MAX + 16], single_dd[PATH_MAX + 16];
        snprintf(double_dd, sizeof(double_dd), "--datadir=%s", datadir);
        snprintf(single_dd, sizeof(single_dd), "-datadir=%s", datadir);
        char *dbl[] = { (char *)CAS_BIN, double_dd, (char *)"--rpcport=39071",
                        (char *)"app", (char *)"transaction-types",
                        (char *)"list", NULL };
        char *sgl[] = { (char *)CAS_BIN, single_dd, (char *)"-rpcport=39071",
                        (char *)"app", (char *)"transaction-types",
                        (char *)"list", NULL };
        char out_dbl[ZCL_COMMAND_EXTENDED_LIST_BUDGET + 1] = {0};
        char out_sgl[ZCL_COMMAND_EXTENDED_LIST_BUDGET + 1] = {0};
        int rc_dbl = cas_run(dbl, home, out_dbl, sizeof(out_dbl));
        int rc_sgl = cas_run(sgl, home, out_sgl, sizeof(out_sgl));

        ASSERT_EQ(rc_dbl, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(rc_dbl, rc_sgl);
        ASSERT(!cas_contains(out_dbl, "UNRECOGNIZED_FLAG"));
        ASSERT(cas_contains(out_dbl, "zcl.transaction_types.index.v2"));
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static int cas_test_tasks_profile(void)
{
    int failures = 0;
    char home[PATH_MAX];
    if (!test_mkdtemp(home, sizeof(home), "z23_task_profile")) {
        perror("task profile fixture");
        return 1;
    }
    TEST("Tasks writes to the named app profile and keeps the default separate") {
        char profile[PATH_MAX + 16], flag[PATH_MAX + 32], out[8192];
        snprintf(profile, sizeof(profile), "%s/work", home);
        snprintf(flag, sizeof(flag), "--datadir=%s", profile);
        char *add[] = {(char *)CAS_BIN, (char *)"app", (char *)"tasks", flag,
            (char *)"--input={\"action\":\"add\",\"expected_revision\":0,\"title\":\"profile witness\"}", NULL};
        char *list[] = {(char *)CAS_BIN, flag, (char *)"app", (char *)"tasks", (char *)"list", NULL};
        char *named[] = {(char *)CAS_BIN, (char *)"app", (char *)"tasks", (char *)"list", profile, NULL};
        char *plain[] = {(char *)CAS_BIN, (char *)"app", (char *)"tasks", (char *)"list", NULL};
        ASSERT_EQ(cas_run(add, home, out, sizeof(out)), 0);
        ASSERT(cas_contains(out, profile));
        ASSERT_EQ(cas_run(list, home, out, sizeof(out)), 0);
        ASSERT(cas_contains(out, "profile witness"));
        ASSERT_EQ(cas_run(named, home, out, sizeof(out)), 0);
        ASSERT(cas_contains(out, "profile witness"));
        snprintf(cas_extra_env, sizeof(cas_extra_env), "ZCL_DATADIR=%s", profile);
        ASSERT_EQ(cas_run(plain, home, out, sizeof(out)), 0);
        ASSERT(!cas_contains(out, "profile witness"));
        PASS();
    } _test_next:;
    cas_extra_env[0] = '\0';
    if (test_rm_rf_recursive(home) != 0) ++failures;
    return failures;
}
#endif

static int cas_test_missing_value_refuses(void)
{
    int failures = 0;
    TEST("CLI-client argv: a bare `-rpcport` (missing \"=value\") is "
         "refused, not silently treated as the RPC method name") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_missingval", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char *argv[] = {
            (char *)CAS_BIN, (char *)"-rpcport", (char *)"status", NULL,
        };
        char out[8192] = {0};
        int rc = cas_run(argv, home, out, sizeof(out));

        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "error=UNRECOGNIZED_FLAG"));
        ASSERT(cas_contains(out, "-rpcport=PORT"));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_typo_after_command_word_refuses(void)
{
    int failures = 0;
    TEST("CLI-client argv: `status --port=N` (typo AFTER the command "
         "word) is still refused — proves the classification/validation "
         "scan does not depend on flag position") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_afterword", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char *argv[] = {
            (char *)CAS_BIN, (char *)"status", (char *)"--port=39071",
            NULL,
        };
        char out[8192] = {0};
        int rc = cas_run(argv, home, out, sizeof(out));

        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "error=UNRECOGNIZED_FLAG"));
        ASSERT(!cas_contains(out, "starting (datadir="));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_mesh_aliases_and_tunnel_port(void)
{
    int failures = 0;
    TEST("CLI-client argv: `mesh vpn/up/ping --help` resolve via short alias, "
         "`tunnel allow --port=22` is accepted, leading `--port=22 tunnel allow` "
         "remains hard-refused") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_mesh_cli", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char *argv_vpn[] = {
            (char *)CAS_BIN, (char *)"mesh", (char *)"vpn", (char *)"--help",
            NULL,
        };
        char out[8192] = {0};
        int rc = cas_run(argv_vpn, home, out, sizeof(out));
        ASSERT_EQ(rc, 0);
        ASSERT(!cas_contains(out, "UNKNOWN_COMMAND"));
        ASSERT(cas_contains(out, "ops.mesh.vpn.status"));

        char *argv_ping[] = {
            (char *)CAS_BIN, (char *)"mesh", (char *)"ping", (char *)"--help",
            NULL,
        };
        memset(out, 0, sizeof(out));
        rc = cas_run(argv_ping, home, out, sizeof(out));
        ASSERT_EQ(rc, 0);
        ASSERT(!cas_contains(out, "UNKNOWN_COMMAND"));
        ASSERT(cas_contains(out, "ops.mesh.ping"));

        char *argv_allow[] = {
            (char *)CAS_BIN, (char *)"tunnel", (char *)"allow",
            (char *)"--port=22", (char *)"--help", NULL,
        };
        memset(out, 0, sizeof(out));
        rc = cas_run(argv_allow, home, out, sizeof(out));
        ASSERT_EQ(rc, 0);
        ASSERT(!cas_contains(out, "UNRECOGNIZED_FLAG"));
        ASSERT(cas_contains(out, "dev.fleet.tunnel.allow"));

        /* MagicDNS alias passes client-side peer selector validation (only
         * empty/oversize selectors refuse MISSING_PEER). */
        char *argv_alias[] = {
            (char *)CAS_BIN, (char *)"-datadir=/nonexistent/z23-alias-check",
            (char *)"tunnel", (char *)"allow", (char *)"--peer=alpha.z23",
            (char *)"--port=22", (char *)"--json", NULL,
        };
        memset(out, 0, sizeof(out));
        (void)cas_run(argv_alias, home, out, sizeof(out));
        ASSERT(!cas_contains(out, "MISSING_PEER"));

        char *argv_lead[] = {
            (char *)CAS_BIN, (char *)"--port=22", (char *)"tunnel",
            (char *)"allow", (char *)"--help", NULL,
        };
        memset(out, 0, sizeof(out));
        rc = cas_run(argv_lead, home, out, sizeof(out));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "error=UNRECOGNIZED_FLAG"));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_bare_status_still_works(void)
{
    int failures = 0;
    TEST("CLI-client argv: bare `status` with NO flags at all is NEVER "
         "refused — it intentionally targets the default local node") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_barestatus", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char *argv[] = { (char *)CAS_BIN, (char *)"status", NULL };
        char out[8192] = {0};
        int rc = cas_run(argv, home, out, sizeof(out));

        ASSERT(!cas_contains(out, "error=UNRECOGNIZED_FLAG"));
        /* No live node in this fresh isolated fixture's default datadir —
         * the E4 local-instances listing fallback, not a node boot. */
        ASSERT(cas_contains(out, "zcl.cli_local_instances.v1"));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_TRANSIENT);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_native_param_conventions_unaffected(void)
{
    int failures = 0;
    TEST("CLI-client argv: legitimate native-command param conventions "
         "(--next) are NOT operator-target flags and are never refused "
         "— the strict validator is deliberately narrow") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_nextparam", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char *argv[] = {
            (char *)CAS_BIN, (char *)"status", (char *)"--next", NULL,
        };
        char out[8192] = {0};
        int rc = cas_run(argv, home, out, sizeof(out));

        ASSERT(!cas_contains(out, "error=UNRECOGNIZED_FLAG"));
        (void)rc;
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_extended_transaction_catalog_fits(void)
{
    int failures = 0;
    TEST("native CLI: the complete 39-type transaction catalog crosses the "
         "8 KiB boundary and still fits its declared 16 KiB budget") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_tx_catalog", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char *argv[] = {
            (char *)CAS_BIN, (char *)"app", (char *)"transaction-types",
            (char *)"list", NULL,
        };
        char out[ZCL_COMMAND_EXTENDED_LIST_BUDGET + 1] = {0};
        int rc = cas_run(argv, home, out, sizeof(out));

        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strlen(out) > ZCL_COMMAND_LIST_BUDGET);
        ASSERT(strlen(out) <= ZCL_COMMAND_EXTENDED_LIST_BUDGET);
        ASSERT(cas_contains(out, "\"data_schema\":\"zcl.transaction_types.index.v2\""));
        ASSERT(cas_contains(out, "\"transaction_type_count\":39"));
        ASSERT(!cas_contains(out, "RESPONSE_BUDGET_EXCEEDED"));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_extended_transaction_guide_fits(void)
{
    int failures = 0;
    TEST("native CLI: the largest transaction guide crosses the 8 KiB "
         "boundary and still fits its declared 16 KiB budget") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_tx_guide", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char *argv[] = {
            (char *)CAS_BIN, (char *)"app", (char *)"transaction-types",
            (char *)"guide", (char *)"--type=zcode_release_anchor", NULL,
        };
        char out[ZCL_COMMAND_EXTENDED_LIST_BUDGET + 1] = {0};
        int rc = cas_run(argv, home, out, sizeof(out));

        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_OK);
        ASSERT(strlen(out) > ZCL_COMMAND_LIST_BUDGET);
        ASSERT(strlen(out) <= ZCL_COMMAND_EXTENDED_LIST_BUDGET);
        ASSERT(cas_contains(out,
                            "\"data_schema\":\"zcl.transaction_type_guide.v1\""));
        ASSERT(cas_contains(out, "\"id\":\"zcode_release_anchor\""));
        ASSERT(!cas_contains(out, "RESPONSE_BUDGET_EXCEEDED"));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_daemon_mode_tolerant_and_warns(void)
{
    int failures = 0;
    TEST("daemon argv: NO command word present + the identical "
         "double-dash typo stays TOLERANT (still attempts to boot) but "
         "WARNs with the exact single-dash correction") {
        uint16_t port = cas_reserve_port();
        if (port == 0) {
            printf("UNOBSERVED (cli_argv_strict: could not reserve a test port — "
                   "daemon-tolerant case)\n");
            return 0;
        }
        char home[PATH_MAX], datadir[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_daemon", "home");
        test_fmt_tmpdir(datadir, sizeof(datadir), "zcl_cas_daemon", "dd");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char datadir_flag[PATH_MAX + 16], rpcport_flag[32], port_flag[32];
        snprintf(datadir_flag, sizeof(datadir_flag), "-datadir=%s", datadir);
        snprintf(rpcport_flag, sizeof(rpcport_flag), "--rpcport=%u", port);
        uint16_t p2p_port = cas_reserve_port();
        snprintf(port_flag, sizeof(port_flag), "-port=%u",
                p2p_port ? p2p_port : 0);

        /* No command word anywhere -> daemon mode. -nolegacyimport/
         * -nobgvalidation keep this fresh/empty fixture datadir from doing
         * any real chain work before the WARN (printed during argv parsing,
         * long before app_init) is captured. */
        char *argv[] = {
            (char *)CAS_BIN, datadir_flag, rpcport_flag, port_flag,
            (char *)"-nolegacyimport", (char *)"-nobgvalidation", NULL,
        };
        /* BOTH halves of the warning are named so the capture keeps reading
         * until the whole line (one fprintf in engine/composition/src/args.c)
         * is in hand regardless of pipe chunking. Generous budget: forking
         * this child under a loaded parallel run can be slow, but stays inside
         * the 300s per-group timeout. */
        static const char *const warn_needles[] = {
            "unrecognized flag '--rpcport=",
            "did you mean -rpcport=PORT?",
            NULL,
        };
        char out[16384] = {0};
        bool saw_warn = cas_run_daemon_wait_for(
            argv, home, warn_needles, 20000, out, sizeof(out));

        if (!saw_warn || !cas_contains(out, "did you mean -rpcport=PORT?"))
            fprintf(stderr, "cas_test_daemon_mode_tolerant_and_warns: "
                    "captured output:\n%s\n", out);
        ASSERT(saw_warn);
        ASSERT(cas_contains(out, "unrecognized flag '--rpcport="));
        ASSERT(cas_contains(out, "did you mean -rpcport=PORT?"));
        /* Tolerant: this is NOT the CLI-client hard refusal. */
        ASSERT(!cas_contains(out, "error=UNRECOGNIZED_FLAG"));
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static bool cas_directory_only(const char *path, const char *allowed)
{
    DIR *d = opendir(path);
    if (!d) return false;
    bool ok = true; struct dirent *entry;
    errno = 0;
    while ((entry = readdir(d)) != NULL) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        if (strcmp(entry->d_name, allowed)) ok = false;
    }
    if (errno) ok = false;
    if (closedir(d)) ok = false;
    return ok;
}

static int cas_test_public_source_record_refuses(void)
{
    int failures = 0;
    TEST("public source-record query refuses before boot") {
        char home[PATH_MAX], datadir[PATH_MAX], lockpath[PATH_MAX], env_home[PATH_MAX + 8];
        char crash[PATH_MAX], beacon[PATH_MAX], output[16384] = {0};
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_source_record", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);
        ASSERT(snprintf(datadir, sizeof(datadir), "%s/%s", home, ZCL_CLI_RELEASE_DATADIR) < (int)sizeof(datadir));
        ASSERT(mkdir(datadir, 0700) == 0);
        ASSERT(snprintf(lockpath, sizeof(lockpath), "%s/zclassic23.pid", datadir) < (int)sizeof(lockpath));
        ASSERT(snprintf(crash, sizeof(crash), "%s/crash_log.txt", datadir) < (int)sizeof(crash));
        ASSERT(snprintf(beacon, sizeof(beacon), "%s/boot_status.json", datadir) < (int)sizeof(beacon));
        ASSERT(snprintf(env_home, sizeof(env_home), "HOME=%s", home) < (int)sizeof(env_home));
        int fd = open(lockpath, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        ASSERT(fd >= 0);
        bool locked = flock(fd, LOCK_EX | LOCK_NB) == 0;
        if (!locked) close(fd);
        ASSERT(locked);
        const char *argv[] = {"/usr/bin/env", "-i", env_home, "PATH=/usr/bin:/bin",
                              CAS_BIN, "--source-record", NULL};
        bool timed_out = false;
        int rc = zcl_spawn_capture_merged_observed(argv, output, sizeof(output), 20000, &timed_out);
        bool clean = !cas_file_exists(crash) && !cas_file_exists(beacon) &&
                     cas_directory_only(datadir, "zclassic23.pid") &&
                     cas_directory_only(home, ZCL_CLI_RELEASE_DATADIR);
        (void)flock(fd, LOCK_UN); close(fd);
        if (rc != 1 || !cas_contains(output, "development binary only"))
            fprintf(stderr, "public source-record rc=%d timeout=%d output=%s\n", rc, timed_out, output);
        ASSERT(!timed_out);
        ASSERT_EQ(rc, 1);
        ASSERT(cas_contains(output, "development binary only"));
        ASSERT(cas_contains(output, "z23 version"));
        ASSERT(!cas_contains(output, "z23 starting"));
        ASSERT(clean);
        PASS();
    } _test_next:;
    return failures;
}
#endif

#if !defined(_WIN32)
/* Keep this exact loopback port occupied throughout the child invocation.
 * CLOEXEC prevents the node from inheriting the fixture's listener. */
static platform_socket_t cas_hold_bind_collision_once(uint16_t *port)
{
    *port = 0;
    platform_socket_t sock = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (sock == PLATFORM_SOCKET_INVALID) return sock;
    struct sockaddr_in address = { .sin_family = AF_INET };
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    size_t size = sizeof(address);
    bool ok = platform_socket_bind(sock, (struct sockaddr *)&address, size) == 0 &&
        platform_socket_listen(sock, 1) == 0 &&
        platform_socket_local_address(sock, (struct sockaddr *)&address, &size) == 0;
    if (ok) *port = ntohs(address.sin_port);
    if (!*port) {
        (void)platform_socket_close(sock);
        *port = 0;
        return PLATFORM_SOCKET_INVALID;
    }
    return sock;
}

static platform_socket_t cas_hold_bind_collision(uint16_t *port)
{
    for (int attempt = 0; attempt < 16; attempt++) {
        platform_socket_t sock = cas_hold_bind_collision_once(port);
        if (sock == PLATFORM_SOCKET_INVALID) return sock; /* Real setup error. */
        if (*port < 39070 || *port > 39073) return sock;
        /* Retry only an excluded lane port, after releasing our exact socket. */
        if (platform_socket_close(sock) != 0) break;
    }
    *port = 0;
    return PLATFORM_SOCKET_INVALID;
}

static bool cas_capture_bind_refusal(const char *root, uint16_t port,
                                     char *out, size_t cap,
                                     struct zcl_spawn_binary_observation *observed)
{
    /* root is a checked PATH_MAX-sized test_mkdtemp result; each buffer
     * reserves the full fixed suffix as well as its terminating byte. */
    char home[PATH_MAX+8], datadir[PATH_MAX+8], home_env[PATH_MAX+16];
    char datadir_flag[PATH_MAX+24], port_flag[32], connect_flag[64];
    snprintf(home, sizeof(home), "%s/home", root);
    snprintf(datadir, sizeof(datadir), "%s/db dir", root);
    if (mkdir(home, 0700) != 0 || mkdir(datadir, 0700) != 0) return false;
    snprintf(home_env, sizeof(home_env), "HOME=%s", home);
    snprintf(datadir_flag, sizeof(datadir_flag), "-datadir=%s", datadir);
    snprintf(port_flag, sizeof(port_flag), "-port=%u", port);
    snprintf(connect_flag, sizeof(connect_flag), "-connect=127.0.0.1:%u", port);
    const char *argv[] = {
        "/usr/bin/env", "-i", home_env, "PATH=/usr/bin:/bin:/usr/local/bin",
        "ZCL_CLI_TEST_NO_SERVICE_LOOKUP=1", CAS_BIN, datadir_flag, port_flag,
        "-bind=127.0.0.1", connect_flag, "-regtest", "-profile=zclassic-only",
        "-operator-lane=test", "-rpcport=0", "-httpsport=-1", "-fsport=0",
        "-nolegacyimport", "-nobgvalidation", "-nofilesync", "-showmetrics=0", NULL,
    };
    /* The native capture owns its child group and bounded reap. Nonzero is
     * expected, but timeout, truncation or unobserved status never qualify.
     * The deadline only bounds a wedged child, so it is fixed and generous,
     * not a guess scaled from a hash sample: a full node boot reaches the P2P
     * bind after sqlite migration and Tor start, 5 s idle but 45 s at load
     * 100+, where a scaled 20 s kill truncated the healthy child mid-boot.
     * It stays under the runner's 300 s silence watchdog (test_parallel.c),
     * which SIGKILLs only this test process and would orphan the child's own
     * process group; this capture kills that group itself. */
    enum { CAS_BIND_REFUSAL_DEADLINE_MS = 180 * 1000 };
    struct zcl_result capture = zcl_spawn_capture_binary_merged(
        argv, out, cap-1, CAS_BIND_REFUSAL_DEADLINE_MS, observed);
    bool complete_refusal = observed->exit_observed && observed->exit_code == 1 &&
        observed->eof && !observed->timed_out && !observed->overflow;
    /* Expected exit 1 makes capture.ok false; the observation is authority. */
    if (!capture.ok && !complete_refusal)
        fprintf(stderr, "bind refusal capture: %s\n", capture.message);
    size_t used = observed->output_len < cap ? observed->output_len : cap-1;
    out[used] = '\0';
    return true;
}

static bool cas_bind_refusal_observed(const char *out,
                                     const struct zcl_spawn_binary_observation *observed)
{
    return observed->exit_observed && observed->exit_code == 1 && observed->eof &&
        !observed->timed_out && !observed->overflow &&
        cas_contains(out, "P2P explicit bind failed:") &&
        cas_contains(out, "(no fallback)") && cas_contains(out, "BOOT_INIT_FAILED") &&
        cas_contains(out, "z23 core node bootstatus -datadir=YOUR_DATADIR\n") &&
        cas_contains(out, "/db dir lane=test") &&
        cas_contains(out, "add -loglevel=debug to the original invocation") &&
        !cas_contains(out, "next[2]:  z23 -datadir=") &&
        cas_contains(out, "stage_reached=network_ready") &&
        !cas_contains(out, "stage_reached=ready");
}

/* Flight-recorder evidence for the refusal check: every component of
 * cas_bind_refusal_observed() as its own fact, and which expected boot
 * message was missing, so a failure shows WHY without a rerun. */
static void cas_note_bind_refusal(bool dispatched, const char *out,
                                  const struct zcl_spawn_binary_observation *o)
{
    static const char *const want[] = {
        "P2P explicit bind failed:", "(no fallback)", "BOOT_INIT_FAILED",
        "stage_reached=network_ready",
    };
    test_note("bind refusal: dispatched=%d exit_observed=%d exit_code=%d "
              "eof=%d timed_out=%d overflow=%d output_len=%zu",
              dispatched, o->exit_observed, o->exit_code, o->eof,
              o->timed_out, o->overflow, o->output_len);
    for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++)
        if (!cas_contains(out, want[i])) test_note("missing: %s", want[i]);
    if (cas_contains(out, "stage_reached=ready"))
        test_note("unexpected: stage_reached=ready present");
    test_note_bytes("child output", out, strlen(out));
}
#endif

static int cas_test_explicit_bind_failure_exits(void)
{
#if defined(_WIN32)
    printf("UNOBSERVED (explicit P2P boot refusal: bounded merged capture is POSIX-only)\n");
    return 0;
#else
    int failures = 0;
    TEST("explicit occupied P2P bind exits nonzero before ready, without fallback") {
        char root[PATH_MAX] = {0};
        bool made = test_mkdtemp(root, sizeof(root), "zcl_cas_bind_exit") != NULL;
        uint16_t port = 0;
        platform_socket_t held = made ? cas_hold_bind_collision(&port) : PLATFORM_SOCKET_INVALID;
        char out[65537] = {0};
        struct zcl_spawn_binary_observation observed = {0};
        bool dispatched = held != PLATFORM_SOCKET_INVALID &&
            cas_capture_bind_refusal(root, port, out, sizeof(out), &observed);
        cas_note_bind_refusal(dispatched, out, &observed);
        bool qualified = dispatched && cas_bind_refusal_observed(out, &observed);
        if (!qualified) fprintf(stderr, "explicit P2P bind fixture output:\n%s\n", out);
        bool closed = held == PLATFORM_SOCKET_INVALID || platform_socket_close(held) == 0;
        bool cleaned = !made || test_rm_rf_recursive(root) == 0;
        ASSERT(made && dispatched);
        ASSERT(qualified);
        ASSERT(closed && cleaned);
        printf("observed exit=1 stage=network_ready bytes=%zu; owned fixture cleaned\n",
               observed.output_len);
        PASS();
    } _test_next:;
    return failures;
#endif
}

static int cas_test_noisetransport_is_recognized(void)
{
    int failures = 0;
    TEST("daemon argv: -noisetransport is a recognized GetBoolArg flag and "
         "never emits the unknown-flag warning") {
        uint16_t rpc_port = cas_reserve_port();
        uint16_t p2p_port = cas_reserve_port();
        if (rpc_port == 0 || p2p_port == 0) {
            printf("UNOBSERVED (cli_argv_strict: could not reserve test ports — "
                   "noisetransport case)\n");
            return 0;
        }
        char home[PATH_MAX], datadir[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_v2", "home");
        test_fmt_tmpdir(datadir, sizeof(datadir), "zcl_cas_v2", "dd");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char datadir_flag[PATH_MAX + 16], rpcport_flag[32], port_flag[32];
        snprintf(datadir_flag, sizeof(datadir_flag), "-datadir=%s", datadir);
        snprintf(rpcport_flag, sizeof(rpcport_flag), "-rpcport=%u", rpc_port);
        snprintf(port_flag, sizeof(port_flag), "-port=%u", p2p_port);
        char *argv[] = {
            (char *)CAS_BIN, datadir_flag, rpcport_flag, port_flag,
            (char *)"-regtest", (char *)"-nolegacyimport",
            (char *)"-nobgvalidation", (char *)"-noisetransport", NULL,
        };
        static const char *const ready_needles[] = {
            "z23 starting", NULL,
        };
        char out[16384] = {0};
        bool started = cas_run_daemon_wait_for(
            argv, home, ready_needles, 20000, out, sizeof(out));

        ASSERT(started);
        ASSERT(!cas_contains(out, "unrecognized flag '-noisetransport'"));

        uint16_t legacy_rpc_port = cas_reserve_port();
        uint16_t legacy_p2p_port = cas_reserve_port();
        if (legacy_rpc_port == 0 || legacy_p2p_port == 0) {
            printf("UNOBSERVED (cli_argv_strict: could not reserve legacy "
                   "noisetransport test ports)\n");
            return failures;
        }
        char legacy_home[PATH_MAX], legacy_datadir[PATH_MAX];
        test_fmt_tmpdir(legacy_home, sizeof(legacy_home),
                        "zcl_cas_legacy_noise", "home");
        test_fmt_tmpdir(legacy_datadir, sizeof(legacy_datadir),
                        "zcl_cas_legacy_noise", "dd");
        (void)test_ensure_tmproot();
        cas_mkdir_p(legacy_home);
        snprintf(datadir_flag, sizeof(datadir_flag), "-datadir=%s",
                 legacy_datadir);
        snprintf(rpcport_flag, sizeof(rpcport_flag), "-rpcport=%u",
                 legacy_rpc_port);
        snprintf(port_flag, sizeof(port_flag), "-port=%u", legacy_p2p_port);
        char *legacy_argv[] = {
            (char *)CAS_BIN, datadir_flag, rpcport_flag, port_flag,
            (char *)"-regtest", (char *)"-nolegacyimport",
            (char *)"-nobgvalidation", (char *)"-v2transport", NULL,
        };
        static const char *const legacy_needles[] = {
            "z23 starting", "-v2transport is deprecated", NULL,
        };
        memset(out, 0, sizeof(out));
        started = cas_run_daemon_wait_for(legacy_argv, legacy_home,
                                          legacy_needles, 20000, out,
                                          sizeof(out));
        ASSERT(started);
        ASSERT(!cas_contains(out, "unrecognized flag '-v2transport'"));
        ASSERT(cas_contains(out, "-v2transport is deprecated"));
        PASS();
    } _test_next:;
    return failures;
}

int test_cli_argv_strict(void);


/* A -datadir= value that does not fit the CLI's path buffer must refuse
 * before any routing: an unchecked copy would chop the cookie directory,
 * and the 511-byte prefix of a chosen path can name another node's
 * directory — the CLI would hand that node's cookie to the wrong lane.
 * Refusal is the standard invalid-invocation exit with a marker the
 * sibling double-dash/missing-value refusals already established. */
static int cas_test_overlong_datadir_refuses(void)
{
    int failures = 0;
    TEST("CLI-client argv: a -datadir= longer than the path buffer is "
         "refused, not chopped into another node's cookie directory") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_overlong", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);

        char over[600];
        memset(over, 'd', sizeof(over) - 1);
        over[sizeof(over) - 1] = '\0';
        char flag[9 + sizeof(over)];
        int fl = snprintf(flag, sizeof(flag), "-datadir=%s", over);
        ASSERT(fl > 0 && (size_t)fl < sizeof(flag));

        char *argv[] = {(char *)CAS_BIN, flag, (char *)"status", NULL};
        char out[8192] = {0};
        int rc = cas_run(argv, home, out, sizeof(out));

        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "DATADIR_TOO_LONG"));
        ASSERT(cas_contains(out, "no silent truncation"));
        ASSERT(!cas_contains(out, "starting (datadir="));
        PASS();
    } _test_next:;
    return failures;
}


#define CAS_RPC_BIN "build/bin/zcl-rpc"

/* Build base + "/" + 200 x 'a' + "/" + 200 x 'b' + "/" + 'c' padding so
 * the whole string is exactly `total` bytes, creating every directory
 * level that fits below `make_upto` bytes (the decoy-bearing prefix). */
static bool cas_build_long_dir(char *out, size_t cap, const char *base,
                               size_t total, size_t make_upto)
{
    int n = snprintf(out, cap, "%s/", base);
    if (n < 0 || (size_t)n + 402 >= total || total + 1 > cap) return false;
    size_t len = (size_t)n;
    memset(out + len, 'a', 200); len += 200; out[len++] = '/';
    memset(out + len, 'b', 200); len += 200; out[len++] = '/';
    memset(out + len, 'c', total - len); out[total] = '\0';
    for (size_t i = (size_t)n; i <= total; i++) {
        if ((out[i] == '/' || i == total) && i <= make_upto) {
            char sv = out[i]; out[i] = '\0';
            cas_mkdir_p(out); out[i] = sv;
        }
    }
    if (make_upto < total) {
        char sv = out[make_upto]; out[make_upto] = '\0';
        cas_mkdir_p(out); out[make_upto] = sv;
    }
    return true;
}

/* The 505-byte and 520-byte fixtures only fit their limits when their base
 * is short, so the root must not inherit the checkout's absolute path
 * length. Prefer the tmpfs root (/dev/shm, as test_body_persist_stage.c
 * does); fall back to ./test-tmp where it is absent (macOS). */
static void cas_fmt_short_tmpdir(char *buf, size_t n, const char *prefix,
                                 const char *tag)
{
    if (access("/dev/shm", W_OK) == 0) {
        int wrote = snprintf(buf, n, "/dev/shm/%s_%d_%s", prefix,
                             (int)getpid(), tag);
        if (wrote > 0 && (size_t)wrote < n)
            return;
    }
    test_fmt_tmpdir(buf, n, prefix, tag);
}

static bool cas_write_decoy(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) return false;
    fputs("decoy:cookie\n", f);
    return fclose(f) == 0;
}

/* An over-long HOME makes the default datadir overflow the buffer; the
 * chopped 511-byte prefix is a real directory holding a decoy .cookie. The
 * client must refuse (DATADIR_TOO_LONG, invalid-invocation exit) and a
 * short explicit -datadir= must still be accepted despite that HOME. */
static int cas_test_overlong_home_default_refuses(void)
{
    int failures = 0;
    char base[PATH_MAX] = "";
    TEST("CLI-client: an over-long HOME makes the default datadir refuse "
         "(DATADIR_TOO_LONG), never a chopped prefix directory") {
        cas_fmt_short_tmpdir(base, sizeof(base), "zcl_cas_homelong", "root");
        (void)test_ensure_tmproot();
        cas_mkdir_p(base);

        char home[1024];
        ASSERT(cas_build_long_dir(home, sizeof(home), base, 520, 511));
        char decoy[1100];
        snprintf(decoy, sizeof(decoy), "%.511s/.cookie", home);
        ASSERT(cas_write_decoy(decoy));

        char *argv[] = {(char *)CAS_BIN, (char *)"status", NULL};
        char out[8192] = {0};
        cas_exec_path = NULL;
        cas_extra_env[0] = '\0';
        int rc = cas_run(argv, home, out, sizeof(out));
        ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "DATADIR_TOO_LONG"));
        ASSERT(cas_contains(out, "no silent truncation"));

        /* A short explicit target is unaffected by the long HOME. */
        char shortdd[PATH_MAX];
        test_fmt_tmpdir(shortdd, sizeof(shortdd), "zcl_cas_homelong", "dd");
        cas_mkdir_p(shortdd);
        char flag[PATH_MAX + 16];
        snprintf(flag, sizeof(flag), "-datadir=%s", shortdd);
        char *argv2[] = {(char *)CAS_BIN, flag, (char *)"status", NULL};
        char out2[8192] = {0};
        (void)cas_run(argv2, home, out2, sizeof(out2));
        ASSERT(!cas_contains(out2, "DATADIR_TOO_LONG"));
        PASS();
    } _test_next:;
    /* Reached on every path, including a failed ASSERT's goto. */
    if (base[0]) (void)test_rm_rf_recursive(base);
    return failures;
}

/* zcl-rpc: an over-long ZCL_DATADIR is refused before any file opens. The
 * datadir is 505 bytes so "<datadir>/.cookie" (513) truncates to
 * "<datadir>/.cooki": a decoy of exactly that name is what the unchecked
 * copy would have read as the node's cookie. */
static int cas_test_zcl_rpc_overlong_datadir_refuses(void)
{
    int failures = 0;
    char base[PATH_MAX] = "";
    TEST("zcl-rpc: an over-long ZCL_DATADIR is refused (DATADIR_TOO_LONG, "
         "non-zero) and the chopped-path decoy cookie is not read") {
        if (!cas_file_exists(CAS_RPC_BIN) ||
            cas_file_mtime(CAS_RPC_BIN) < cas_file_mtime("tools/zcl-rpc.c")) {
            printf("SKIP (cli_argv_strict: %s missing or stale — zcl-rpc "
                   "fixture)\n", CAS_RPC_BIN);
            goto _test_next;
        }
        cas_fmt_short_tmpdir(base, sizeof(base), "zcl_cas_rpclong", "root");
        (void)test_ensure_tmproot();
        cas_mkdir_p(base);
        char dd[1024];
        ASSERT(cas_build_long_dir(dd, sizeof(dd), base, 505, 505));
        char decoy[1100];
        snprintf(decoy, sizeof(decoy), "%s/.cooki", dd);
        ASSERT(cas_write_decoy(decoy));

        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_rpclong", "home");
        cas_mkdir_p(home);
        snprintf(cas_extra_env, sizeof(cas_extra_env), "ZCL_DATADIR=%s", dd);
        cas_exec_path = CAS_RPC_BIN;
        char *argv[] = {(char *)CAS_RPC_BIN, (char *)"getblockcount", NULL};
        char out[8192] = {0};
        int rc = cas_run(argv, home, out, sizeof(out));
        cas_exec_path = NULL;
        cas_extra_env[0] = '\0';
        ASSERT(rc != 0);
        ASSERT(cas_contains(out, "DATADIR_TOO_LONG"));
        ASSERT(!cas_contains(out, "decoy"));
        PASS();
    } _test_next:;
    /* Reached on every path, including a failed ASSERT's goto. */
    if (base[0]) (void)test_rm_rf_recursive(base);
    return failures;
}
#if !defined(_WIN32)
static int cas_test_capture_evidence(void)
{
    int failures = 0;
    TEST("CLI capture: bounded merged tail and outcome retain the actual child") {
        char *argv[] = {"/bin/sh", "-c",
            "printf stdout-prefix; printf '%0800d' 0; printf CLI_TAIL >&2; exit 7", NULL};
        char home[PATH_MAX], out[32], evidence[TEST_EVIDENCE_CAP + 512];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_capture") != NULL);
        test_evidence_reset(); cas_exec_path = "/bin/sh"; cas_capture_safe_note = true;
        int rc = cas_run(argv, home, out, sizeof(out));
        cas_exec_path = NULL; cas_capture_safe_note = false;
        bool cleaned = rmdir(home) == 0;
        (void)test_evidence_render(evidence, sizeof(evidence), __FILE__, __LINE__);
        ASSERT(rc == 7 && strncmp(out, "stdout-prefix", 13) == 0);
        ASSERT(cleaned);
        ASSERT(strstr(evidence, "CLI_TAIL") != NULL);
        ASSERT(strstr(evidence, "observed=1") && strstr(evidence, "eof=1"));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_capture_withheld(void)
{
    int failures = 0;
    TEST("CLI capture: metadata-only path withholds child and argv secrets") {
        char *argv[] = {"/bin/sh", "-c", "printf CHILD_SECRET; exit 3", "ARGV_SECRET", NULL};
        char home[PATH_MAX], out[32], evidence[TEST_EVIDENCE_CAP + 512];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_capture") != NULL);
        test_evidence_reset(); cas_exec_path = "/bin/sh"; cas_capture_safe_note = false;
        int rc = cas_run(argv, home, out, sizeof(out));
        cas_exec_path = NULL;
        bool cleaned = rmdir(home) == 0;
        (void)test_evidence_render(evidence, sizeof(evidence), __FILE__, __LINE__);
        ASSERT(rc == 3 && strcmp(out, "CHILD_SECRET") == 0);
        ASSERT(cleaned);
        ASSERT(strstr(evidence, "CHILD_SECRET") == NULL && strstr(evidence, "ARGV_SECRET") == NULL);
        ASSERT(strstr(evidence, "observed=1") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_daemon_evidence(void)
{
    int failures = 0;
    TEST("CLI daemon capture: needle stop preserves observed merged tail") {
        char *argv[] = {"/bin/sh", "-c",
            "printf READY; printf '%0800d-DAEMON_END' 0 >&2; exec sleep 30", NULL};
        const char *const needles[] = {"READY", "DAEMON_END", NULL};
        char home[PATH_MAX], out[1024], evidence[TEST_EVIDENCE_CAP + 512];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_daemon") != NULL);
        test_evidence_reset(); cas_exec_path = "/bin/sh"; cas_capture_safe_note = true;
        bool found = cas_run_daemon_wait_for(argv, home, needles, 3000, out, sizeof(out));
        cas_exec_path = NULL; cas_capture_safe_note = false;
        bool cleaned = rmdir(home) == 0;
        (void)test_evidence_render(evidence, sizeof(evidence), __FILE__, __LINE__);
        ASSERT(found && strstr(out, "READY") != NULL);
        ASSERT(cleaned);
        ASSERT(strstr(evidence, "DAEMON_END") != NULL);
        ASSERT(strstr(evidence, "stop=needle") && strstr(evidence, "eof=0"));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_signal_evidence(void)
{
    int failures = 0;
    TEST("CLI capture: signaled child retains its observed status") {
        char *argv[] = {"/bin/sh", "-c", "kill -TERM $$", NULL};
        char home[PATH_MAX], out[32], evidence[TEST_EVIDENCE_CAP + 512];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_signal") != NULL);
        test_evidence_reset(); cas_exec_path = "/bin/sh";
        int rc = cas_run(argv, home, out, sizeof(out));
        cas_exec_path = NULL;
        bool cleaned = rmdir(home) == 0;
        (void)test_evidence_render(evidence, sizeof(evidence), __FILE__, __LINE__);
        ASSERT(rc == -100 - SIGTERM);
        ASSERT(cleaned);
        ASSERT(strstr(evidence, "observed=1") && strstr(evidence, "signal=15"));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_daemon_timeout_evidence(void)
{
    int failures = 0;
    TEST("CLI daemon capture: timeout is distinct from needle stop") {
        char *argv[] = {"/bin/sh", "-c", "exec sleep 30", NULL};
        const char *const needles[] = {"not-produced", NULL};
        char home[PATH_MAX], out[32], evidence[TEST_EVIDENCE_CAP + 512];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_timeout") != NULL);
        test_evidence_reset(); cas_exec_path = "/bin/sh";
        bool found = cas_run_daemon_wait_for(argv, home, needles, 100, out, sizeof(out));
        cas_exec_path = NULL;
        bool cleaned = rmdir(home) == 0;
        (void)test_evidence_render(evidence, sizeof(evidence), __FILE__, __LINE__);
        ASSERT(!found);
        ASSERT(cleaned);
        ASSERT(strstr(evidence, "stop=timeout") && strstr(evidence, "observed=1"));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_daemon_read_error_classification(void)
{
    int failures = 0;
    TEST("CLI daemon capture: successful partial reads ignore stale errno") {
        int fds[2]; ASSERT(pipe(fds) == 0);
        ASSERT(write(fds[1], "part", 4) == 4);
        char out[32] = {0}; size_t pos = 0;
        const char *const needles[] = {"absent", NULL};
        struct test_child_merged capture = {0}; bool error = false;
        errno = EIO;
        int result = cas_daemon_read_chunk(fds[0], out, sizeof(out), &pos,
                                           needles, &capture, &error);
        close(fds[0]); close(fds[1]);
        ASSERT(result == -1 && strcmp(out, "part") == 0);
        ASSERT(!error);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_daemon_invalid_poll(void)
{
    int failures = 0;
    TEST("CLI daemon capture: invalid descriptor is a poll error") {
        int fds[2]; ASSERT(pipe(fds) == 0);
        int fd = fds[0]; close(fds[0]); close(fds[1]);
        bool poll_error = false;
        int result = cas_daemon_poll_readable(fd, 1, &poll_error);
        ASSERT(result == -1 && poll_error);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_daemon_natural_exit(void)
{
    int failures = 0;
    TEST("CLI daemon capture: natural nonzero exit is named") {
        char *argv[] = {"/bin/sh", "-c", "printf partial; exit 7", NULL};
        const char *const needles[] = {"not-produced", NULL};
        char home[PATH_MAX], out[32], evidence[TEST_EVIDENCE_CAP + 512];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_exit") != NULL);
        test_evidence_reset(); cas_exec_path = "/bin/sh";
        bool found = cas_run_daemon_wait_for(argv, home, needles, 3000, out, sizeof(out));
        cas_exec_path = NULL;
        bool cleaned = rmdir(home) == 0;
        (void)test_evidence_render(evidence, sizeof(evidence), __FILE__, __LINE__);
        ASSERT(!found && strcmp(out, "partial") == 0);
        ASSERT(cleaned);
        ASSERT(strstr(evidence, "observed=1") && strstr(evidence, "exit=7"));
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int cas_test_unsupported_profile(void)
{
    int failures = 0;
    TEST("CLI rejects profile selector in either order") {
        char home[PATH_MAX], out[8192], path[PATH_MAX + 32];
        struct stat st;
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_profile") != NULL);
        char dirarg[PATH_MAX + 16];
        snprintf(dirarg, sizeof(dirarg), "-datadir=%s", home);
        char *early[] = {CAS_BIN, dirarg, "--testnet-profile=fixture", "sentinel", NULL};
        ASSERT(cas_run(early, home, out, sizeof(out)) == ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "error=UNSUPPORTED_PROFILE"));
        char *early_first[] = {CAS_BIN, "--testnet-profile=fixture", "sentinel", NULL};
        ASSERT(cas_run(early_first, home, out, sizeof(out)) == ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "error=UNSUPPORTED_PROFILE"));
        char *late[] = {CAS_BIN, dirarg, "sentinel", "-testnet-profile=fixture", NULL};
        ASSERT(cas_run(late, home, out, sizeof(out)) == ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "error=UNSUPPORTED_PROFILE"));
        char *late_long[] = {CAS_BIN, dirarg, "sentinel", "--testnet-profile=ironwood", NULL};
        ASSERT(cas_run(late_long, home, out, sizeof(out)) == ZCL_COMMAND_EXIT_INVALID);
        ASSERT(cas_contains(out, "error=UNSUPPORTED_PROFILE"));
        ASSERT(!cas_contains(out, "Invalid or unsafe testnet profile invocation."));
        ASSERT(snprintf(path, sizeof(path), "%s/.cookie", home) > 0);
        ASSERT(lstat(path, &st) != 0 && errno == ENOENT);
        test_cleanup_tmpdir(home);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_profile_config(void)
{
    int failures = 0;
    TEST("CLI refuses profile in selected config before cookie read") {
        char home[PATH_MAX], path[PATH_MAX + 32], dirarg[PATH_MAX + 16], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_profile_config") != NULL);
        snprintf(path, sizeof(path), "%s/z23.conf", home);
        FILE *f = fopen(path, "w");
        ASSERT(f != NULL);
        ASSERT(fputs("--testnet-profile=fixture\n", f) >= 0);
        ASSERT(fclose(f) == 0);
        snprintf(dirarg, sizeof(dirarg), "-datadir=%s", home);
        char *args[] = {CAS_BIN, "sentinel", dirarg, NULL};
        ASSERT(cas_run(args, home, out, sizeof(out)) != 0);
        ASSERT(cas_contains(out, "error=UNSUPPORTED_PROFILE"));
        ASSERT(!cas_contains(out, "no RPC cookie"));
        snprintf(cas_extra_env, sizeof(cas_extra_env), "ZCL_DATADIR=%s", home);
        char *env_args[] = {CAS_BIN, "sentinel", NULL};
        int env_rc = cas_run(env_args, home, out, sizeof(out));
        cas_extra_env[0] = 0;
        ASSERT(env_rc != 0);
        ASSERT(cas_contains(out, "error=UNSUPPORTED_PROFILE"));
        test_cleanup_tmpdir(home);
        PASS();
    } _test_next:;
    return failures;
}


#if !defined(_WIN32)
static int cas_test_filesync_endpoint(void)
{
    int failures = 0;
    TEST("filesync connects to the explicitly selected local port") {
        char home[PATH_MAX], flag[PATH_MAX + 16], endpoint[64], out[16384];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_filesync_endpoint") != NULL);
        ASSERT(snprintf(flag, sizeof(flag), "-datadir=%s", home) > 0);
        int listener = socket(AF_INET, SOCK_STREAM, 0);
        ASSERT(listener >= 0);
        struct sockaddr_in address = { .sin_family = AF_INET };
        address.sin_addr.s_addr = htonl(0x7f000001u);
        ASSERT(bind(listener, (const struct sockaddr *)&address, sizeof(address)) == 0);
        socklen_t len = sizeof(address);
        ASSERT(getsockname(listener, (struct sockaddr *)&address, &len) == 0);
        ASSERT(listen(listener, 1) == 0);
        ASSERT(snprintf(endpoint, sizeof(endpoint), "-filesync=127.0.0.1:%u",
                        (unsigned)ntohs(address.sin_port)) > 0);
        pid_t receiver = fork();
        ASSERT(receiver >= 0);
        if (receiver == 0) {
            struct pollfd p = { .fd = listener, .events = POLLIN };
            int ready = poll(&p, 1, 20000);
            int client = ready > 0 ? accept(listener, NULL, NULL) : -1;
            if (client >= 0) close(client);
            close(listener);
            _exit(client >= 0 ? 0 : 1);
        }
        char *argv[] = {(char *)CAS_BIN, flag, endpoint, (char *)"-nolegacyimport", NULL};
        const char *needles[] = {"BOOT_FILESYNC_FAILED", NULL};
        bool reported = cas_run_daemon_wait_for(argv, home, needles, 20000, out, sizeof(out));
        int status = 0;
        bool accepted = waitpid(receiver, &status, 0) == receiver && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        close(listener);
        (void)test_rm_rf_recursive(home);
        ASSERT(reported && accepted);
        PASS();
    } _test_next:;
    return failures;
}


static int cas_test_research_refusals(void)
{
    int failures = 0;
    TEST("research selector refuses ambiguous and non-node invocations") {
        char home[PATH_MAX], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research") != NULL);
        char *bad[][5] = {
            {(char *)CAS_BIN, (char *)"-testnet-profile=unknown", NULL},
            {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood", (char *)"-testnet", NULL},
            {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood", (char *)"-gui", NULL},
            {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
             (char *)"--testnet-profile=ironwood", NULL},
            {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
             (char *)"-datadir=a", (char *)"-datadir=b", NULL},
        };
        bool refused = true;
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            int rc = cas_run(bad[i], home, out, sizeof(out));
            refused = refused && rc != 0 && strstr(out, "Invalid or unsafe testnet profile");
        }
        char *cli[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
                       (char *)"status", NULL};
        int cli_rc = cas_run(cli, home, out, sizeof(out));
        (void)test_rm_rf_recursive(home);
        ASSERT(refused && cli_rc != 0 && strstr(out, "error=UNSUPPORTED_PROFILE"));
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_research_unmarked_refuses(void)
{
    int failures = 0;
    TEST("research profile refuses a populated unmarked directory") {
        char home[PATH_MAX], dir[PATH_MAX + 64], file[PATH_MAX + 96];
        char flag[PATH_MAX + 16], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research_old") != NULL);
        int d = snprintf(dir, sizeof(dir), "%s/ironwood-research", home);
        int f = snprintf(file, sizeof(file), "%s/node.db", dir);
        int a = snprintf(flag, sizeof(flag), "-datadir=%s", home);
        ASSERT(d > 0 && (size_t)d < sizeof(dir) && f > 0 &&
               (size_t)f < sizeof(file) && a > 0 && (size_t)a < sizeof(flag));
        ASSERT(mkdir(dir, 0755) == 0 && chmod(dir, 0755) == 0);
        FILE *fp = fopen(file, "w");
        ASSERT(fp != NULL);
        ASSERT(fputs("old-state", fp) >= 0 && fclose(fp) == 0);
        char *argv[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
                        flag, (char *)"-testballotcatalog=0000000000000000000000000000000000000000000000000000000000000000",
                        (char *)"-help", NULL};
        int rc = cas_run(argv, home, out, sizeof(out));
        struct stat st;
        bool intact = stat(file, &st) == 0 && st.st_size == 9;
        bool mode_unchanged = stat(dir, &st) == 0 && (st.st_mode & 0777) == 0755;
        (void)test_rm_rf_recursive(home);
        ASSERT(rc != 0 && strstr(out, "directory identity") && intact && mode_unchanged);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_research_direct_refuses(void)
{
    int failures = 0;
    TEST("direct mode refuses research selectors before writing") {
        char home[PATH_MAX], target[PATH_MAX + 32], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research_direct") != NULL);
        ASSERT(snprintf(target, sizeof(target), "%s/target", home) > 0);
        const char *selectors[] = {"-testnet-profile=ironwood",
            "--testnet-profile=ironwood", "-testnet-profile=unknown", "-testnet-profile"};
        bool refused = true;
        for (size_t i = 0; i < sizeof(selectors) / sizeof(selectors[0]); i++) {
            char *argv[] = {(char *)CAS_BIN, (char *)"--importchainstate",
                            home, target, (char *)selectors[i], NULL};
            int rc = cas_run(argv, home, out, sizeof(out));
            struct stat st;
            refused = refused && rc != 0 &&
                strstr(out, "Invalid or unsafe testnet profile invocation.") &&
                lstat(target, &st) != 0 && errno == ENOENT;
        }
        (void)test_rm_rf_recursive(home);
        ASSERT(refused);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_research_reordered_direct(void)
{
    int failures = 0;
    TEST("reordered imports refuse research selectors before writing") {
        char home[PATH_MAX], target[PATH_MAX + 32], flag[PATH_MAX + 16], out[8192];
        ASSERT(test_mkdtemp(home, sizeof home, "cas_research_reordered") != NULL);
        ASSERT(snprintf(target, sizeof target, "%s/target", home) > 0);
        ASSERT(snprintf(flag, sizeof flag, "-datadir=%s", home) > 0);
        const char *verbs[] = {"--importblockindex", "--importchainstate"};
        bool refused = true;
        for (size_t i = 0; i < sizeof verbs / sizeof verbs[0]; i++) {
            char *argv[] = {(char *)CAS_BIN, flag, (char *)verbs[i], home, target,
                            (char *)"-testnet-profile=ironwood", NULL};
            int rc = cas_run(argv, home, out, sizeof out);
            struct stat st;
            refused = refused && rc != 0 &&
                strstr(out, "Invalid or unsafe testnet profile invocation.") &&
                lstat(target, &st) != 0 && errno == ENOENT;
        }
        (void)test_rm_rf_recursive(home);
        ASSERT(refused);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_research_bench_dispatch(void)
{
    int failures = 0;
    TEST("research selector never enters benchmark dispatch") {
        char home[PATH_MAX], flag[PATH_MAX + 16], out[8192];
        ASSERT(test_mkdtemp(home, sizeof home, "cas_research_bench") != NULL);
        ASSERT(snprintf(flag, sizeof flag, "-datadir=%s", home) > 0);
        char *before[] = {CAS_BIN, flag, "-testnet-profile=ironwood", "-bench-x", "sentinel", NULL};
        int before_rc = cas_run(before, home, out, sizeof out);
        bool before_refused = before_rc == 1 && strstr(out, "Invalid or unsafe testnet profile invocation.");
        char *after[] = {CAS_BIN, flag, "-testnet-profile=ironwood", "sentinel", "-bench-x", NULL};
        int after_rc = cas_run(after, home, out, sizeof out);
        bool client_only = after_rc == 2 && strstr(out, "error=UNSUPPORTED_PROFILE");
        char *node[] = {CAS_BIN, flag, "-testnet-profile=ironwood", "-bench-x", NULL};
        int node_rc = cas_run(node, home, out, sizeof out);
        bool node_refused = node_rc == 1 && strstr(out, "Invalid or unsafe testnet profile invocation.");
        test_cleanup_tmpdir(home);
        ASSERT(before_refused && client_only && node_refused);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_research_nonclient_dispatch(void)
{
    int failures = 0;
    TEST("research selector refuses non-client entry points") {
        char home[PATH_MAX], out[8192];
        ASSERT(test_mkdtemp(home, sizeof home, "cas_research_nonclient") != NULL);
        char *cases[][5] = {
            {CAS_BIN, "--app-host-worker", "-testnet-profile=ironwood", NULL},
            {CAS_BIN, "--source-record", "-testnet-profile=ironwood", NULL},
            {CAS_BIN, "--ui-present-host", "-testnet-profile=ironwood", NULL},
            {CAS_BIN, "-gui", "-testnet-profile=ironwood", NULL},
            {CAS_BIN, "jsonq", "-testnet-profile=ironwood", NULL},
            {CAS_BIN, "mcp", "serve", "-testnet-profile=ironwood", NULL},
            {CAS_BIN, "ops.mesh.device.host.client", "-testnet-profile=ironwood", NULL},
        };
        bool refused = true;
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            int rc = cas_run(cases[i], home, out, sizeof out);
            refused = refused && rc == 1 && strstr(out, "Invalid or unsafe testnet profile invocation.");
        }
        test_cleanup_tmpdir(home);
        ASSERT(refused);
        PASS();
    } _test_next:;
    return failures;
}

/* One alias with the selector after it is refused as the unsupported profile
 * it is, not as "Invalid or unsafe testnet profile invocation"; with the
 * selector before it, it is refused too.  Every pair is judged on its own. */
static bool cas_alias_pair_refused(const char *alias, const char *selector,
                                   const char *home)
{
    char out[8192] = {0};
    char *after[] = {CAS_BIN, (char *)alias, (char *)selector, NULL};
    int after_rc = cas_run(after, home, out, sizeof(out));
    bool after_refused = after_rc == ZCL_COMMAND_EXIT_INVALID &&
        strstr(out, "error=UNSUPPORTED_PROFILE") && !strstr(out, "zcl.public_status") &&
        !strstr(out, "Invalid or unsafe testnet profile invocation.");
    char *before[] = {CAS_BIN, (char *)selector, (char *)alias, NULL};
    int before_rc = cas_run(before, home, out, sizeof(out));
    bool before_refused = before_rc == ZCL_COMMAND_EXIT_INVALID &&
        strstr(out, "error=UNSUPPORTED_PROFILE") && !strstr(out, "zcl.public_status");
    if (!after_refused || !before_refused)
        fprintf(stderr, "alias %s selector %s: after rc=%d refused=%d before rc=%d refused=%d\n",
                alias, selector, after_rc, after_refused, before_rc, before_refused);
    return after_refused && before_refused;
}

static int cas_test_research_client_aliases(void)
{
    int failures = 0;
    TEST("research selector refuses client aliases in either order") {
        char home[PATH_MAX], path[PATH_MAX + 32];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research_alias") != NULL);
        const char *aliases[] = {"--status", "--summary", "--agent"};
        const char *selectors[] = {"-testnet-profile=ironwood", "--testnet-profile=ironwood"};
        bool refused = true;
        for (size_t i = 0; i < sizeof(aliases) / sizeof(aliases[0]); i++) {
            for (size_t j = 0; j < sizeof(selectors) / sizeof(selectors[0]); j++) {
                bool pair_refused = cas_alias_pair_refused(aliases[i], selectors[j], home);
                refused = refused && pair_refused;
            }
        }
        ASSERT(snprintf(path, sizeof(path), "%s/%s", home,
                      ZCL_CLI_RELEASE_DATADIR) > 0);
        struct stat st;
        bool untouched = lstat(path, &st) != 0 && errno == ENOENT;
        test_cleanup_tmpdir(home);
        ASSERT(refused && untouched);
        PASS();
    } _test_next:;
    return failures;
}

/* The method route is refused with the selector on either side of it, and
 * with explicit target flags still present. */
static bool cas_method_orders_refused(char *const after[], char *const before[],
                                      char *const targeted[], const char *home)
{
    char out[8192] = {0};
    int after_rc = cas_run(after, home, out, sizeof(out));
    bool after_refused = after_rc == ZCL_COMMAND_EXIT_INVALID && strstr(out, "error=UNSUPPORTED_PROFILE");
    int before_rc = cas_run(before, home, out, sizeof(out));
    bool before_refused = before_rc == ZCL_COMMAND_EXIT_INVALID && strstr(out, "error=UNSUPPORTED_PROFILE");
    int targeted_rc = cas_run(targeted, home, out, sizeof(out));
    bool targeted_refused = targeted_rc == ZCL_COMMAND_EXIT_INVALID && strstr(out, "error=UNSUPPORTED_PROFILE");
    if (!after_refused || !before_refused || !targeted_refused)
        fprintf(stderr, "method order: after rc=%d refused=%d before rc=%d refused=%d targeted rc=%d refused=%d\n",
                after_rc, after_refused, before_rc, before_refused, targeted_rc, targeted_refused);
    return after_refused && before_refused && targeted_refused;
}

/* The plain client route still names the explicit target in its output. */
static bool cas_plain_names_target(char *const argv[], const char *home,
                                   char *out, size_t cap, int *rc)
{
    *rc = cas_run(argv, home, out, cap);
    return *rc != ZCL_COMMAND_EXIT_INVALID && *rc > 0 &&
        strstr(out, "error=CONNECT_REFUSED") && strstr(out, "/target/.cookie");
}

static int cas_test_research_method_order(void)
{
    int failures = 0;
    TEST("research selector refuses a method in either order; explicit target flags stay the client route") {
        char home[PATH_MAX], out[8192] = {0}, flag[PATH_MAX + 32];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research_order") != NULL);
        ASSERT(snprintf(flag, sizeof(flag), "-datadir=%s/target", home) > 0);
        char *after[] = {CAS_BIN, "getblockcount", "-testnet-profile=ironwood", NULL};
        char *before[] = {CAS_BIN, "-testnet-profile=ironwood", "getblockcount", NULL};
        char *targeted[] = {CAS_BIN, "getblockcount", flag, "-rpcport=28023",
                            "--testnet-profile=ironwood", NULL};
        char *plain[] = {CAS_BIN, "getblockcount", flag, "-rpcport=28023", NULL};
        bool orders_refused = cas_method_orders_refused(after, before, targeted, home);
        int plain_rc = 0;
        bool plain_named = cas_plain_names_target(plain, home, out, sizeof(out), &plain_rc);
        if (!orders_refused || !plain_named)
            fprintf(stderr, "method order: plain rc=%d named=%d out=%s\n", plain_rc, plain_named, out);
        test_cleanup_tmpdir(home);
        ASSERT(orders_refused && plain_named);
        PASS();
    } _test_next:;
    return failures;
}

/* The selector is one spelling. In any other letter case its name used to
 * match no check at all, so every route read it as "no selector": the client
 * forwarded it and reached for its default target's cookie, and a worker or a
 * direct import started as if nothing had been asked.
 *
 * A client or tool route always returns, so there the refusal is also an
 * exit code. A route that may start something runs bounded: the refusal text
 * must appear before the deadline and the child is then killed, so an
 * unfixed binary cannot hang the test. */
static bool cas_selector_case_refused(char *const argv[], const char *home,
                                      bool returns, char *out, size_t cap)
{
    static const char *const needle = "the selector is spelled -testnet-profile";
    const char *const needles[] = {needle, NULL};
    if (!returns)
        return cas_run_daemon_wait_for(argv, home, needles, 4000, out, cap);
    int rc = cas_run(argv, home, out, cap);
    return rc == 1 && cas_contains(out, needle);
}

static int cas_test_research_selector_case(void)
{
    int failures = 0;
    TEST("research selector in any other letter case is refused on every route") {
        char home[PATH_MAX], out[8192], dd[PATH_MAX + 32];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research_case") != NULL);
        ASSERT(snprintf(dd, sizeof(dd), "-datadir=%s/dd", home) > 0);
        /* "@" stands for the selector; `returns` marks a client or tool
         * route. The longest route has four words, so the slot array needs
         * five: the loop stops on its null terminator. */
        const struct { const char *a[5]; bool returns; } routes[] = {
            {{CAS_BIN, "@", "getblockcount"}, true},
            {{CAS_BIN, "getblockcount", "@"}, true},
            {{CAS_BIN, "--status", "@"}, true},
            {{CAS_BIN, "@", "--agent"}, true},
            {{CAS_BIN, "--app-host-worker", "@"}, false},
            {{CAS_BIN, "-gui", "@"}, false},
            {{CAS_BIN, "jsonq", "@"}, true},
            {{CAS_BIN, "mcp", "serve", "@"}, true},
        };
        const char *const spellings[] = {"-Testnet-profile=ironwood",
            "--TESTNET-PROFILE=ironwood", "-Testnet-Profile=ironwood", "-Testnet-profile"};
        bool refused = true;
        for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
            for (size_t j = 0; j < sizeof(spellings) / sizeof(spellings[0]); j++) {
                char *argv[5] = {0};
                for (size_t k = 0; routes[i].a[k]; k++)
                    argv[k] = (char *)(routes[i].a[k][0] == '@' ? spellings[j] : routes[i].a[k]);
                bool ok = cas_selector_case_refused(argv, home, routes[i].returns,
                                                    out, sizeof(out));
                if (!ok)
                    fprintf(stderr, "selector case: route %zu spelling %zu: %s\n", i, j, out);
                refused = refused && ok;
            }
        }
        /* A direct import is refused before its datadir exists. */
        char *direct[] = {CAS_BIN, "--importblockindex", dd, (char *)spellings[0], NULL};
        bool direct_refused = cas_selector_case_refused(direct, home, false, out, sizeof(out));
        bool untouched = !cas_file_exists(dd + 9);
        test_cleanup_tmpdir(home);
        if (!refused || !direct_refused || !untouched)
            fprintf(stderr, "selector case: routes=%d direct=%d untouched=%d\n",
                    refused, direct_refused, untouched);
        ASSERT(refused && direct_refused && untouched);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_research_marker_guards(void)
{
    int failures = 0;
    TEST("research marker recovers interruption and blocks missing selector") {
        char home[PATH_MAX], dir[PATH_MAX + 64], marker[PATH_MAX + 100], pending[PATH_MAX + 110];
        char parent[PATH_MAX + 16], final[PATH_MAX + 80], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research_marker") != NULL);
        ASSERT(snprintf(dir, sizeof(dir), "%s/ironwood-research", home) > 0);
        ASSERT(snprintf(marker, sizeof(marker), "%s/.z23-research-profile", dir) > 0);
        ASSERT(snprintf(pending, sizeof(pending), "%s.pending", marker) > 0);
        ASSERT(snprintf(parent, sizeof(parent), "-datadir=%s", home) > 0);
        ASSERT(snprintf(final, sizeof(final), "-datadir=%s", dir) > 0);
        ASSERT(mkdir(dir, 0700) == 0);
        FILE *fp = fopen(pending, "w");
        ASSERT(fp != NULL && fclose(fp) == 0);
        char *unselected[] = {(char *)CAS_BIN, final, (char *)"-help", NULL};
        int pending_rc = cas_run(unselected, home, out, sizeof(out));
        bool pending_refused = pending_rc != 0 && strstr(out, "requires its selector");
        char *selected[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
                            parent, (char *)"-testballotcatalog=0000000000000000000000000000000000000000000000000000000000000000",
                            (char *)"-help", NULL};
        int invalid_rc = cas_run(selected, home, out, sizeof(out));
        struct stat st;
        bool invalid_intact = stat(pending, &st) == 0 && st.st_size == 0;
        fp = fopen(pending, "w");
        ASSERT(fp != NULL && fputs("z23-research-profile:ironwood:v1\n", fp) >= 0 &&
               fclose(fp) == 0);
        int partial_rc = cas_run(selected, home, out, sizeof(out));
        bool partial_recovered = partial_rc == 0;
        int missing_rc = cas_run(unselected, home, out, sizeof(out));
        bool missing_refused = missing_rc != 0 && strstr(out, "requires its selector");
        (void)test_rm_rf_recursive(home);
        ASSERT(pending_refused && invalid_rc != 0 && invalid_intact &&
               partial_recovered && missing_refused);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_research_empty_mode(void)
{
    int failures = 0;
    TEST("empty research directory becomes private") {
        char home[PATH_MAX], dir[PATH_MAX + 64], flag[PATH_MAX + 16], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research_empty") != NULL);
        ASSERT(snprintf(dir, sizeof(dir), "%s/ironwood-research", home) > 0);
        ASSERT(snprintf(flag, sizeof(flag), "-datadir=%s", home) > 0);
        ASSERT(mkdir(dir, 0755) == 0 && chmod(dir, 0755) == 0);
        /* Consent precedes identity: without a pinned catalog the launch stops
         * before the directory is made private. */
        char *argv[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
                        flag, (char *)"-testballotcatalog=0000000000000000000000000000000000000000000000000000000000000000",
                        (char *)"-help", NULL};
        int rc = cas_run(argv, home, out, sizeof(out));
        struct stat st;
        bool private = stat(dir, &st) == 0 && (st.st_mode & 0777) == 0700;
        (void)test_rm_rf_recursive(home);
        ASSERT(rc == 0 && private);
        PASS();
    } _test_next:;
    return failures;
}

static bool cas_profile_route_help(const char *home, char *parent, const char *release_out)
{
    char out[8192];
    bool release_route = strstr(release_out, "Ironwood profile ironwood-release2: projected reducer route=rehearsal; "
                                "this profile uses rehearsal block application") != NULL;
    char *rehearsal[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
        parent, (char *)"-testballotcatalog=bb447e1ae3827c976f4ff08a5b5ac7379fa486ce1bc13480f3e9db7e0dc733af",
        (char *)"-help", NULL};
    int rehearsal_rc = cas_run(rehearsal, home, out, sizeof(out));
    bool rehearsal_route = strstr(out, "Ironwood profile ironwood-research: projected reducer route=rehearsal; "
                                  "this profile uses rehearsal block application") != NULL;
    char *plain[] = {(char *)CAS_BIN, parent, (char *)"-help", NULL};
    int plain_rc = cas_run(plain, home, out, sizeof(out));
    return release_route && rehearsal_rc == 0 && rehearsal_route &&
           plain_rc == 0 && !strstr(out, "projected reducer route=");
}

static bool cas_release_alias_route(char **selected, const char *home,
                                    char *out, size_t cap)
{
    selected[1] = (char *)"-testnet-profile=ironwood-testnet";
    return cas_run(selected, home, out, cap) == 0 &&
        strstr(out, "Ironwood profile ironwood-release2: projected reducer route=") != NULL;
}

static bool cas_release_routes(char **selected, const char *home, char *parent,
                               char *out, size_t cap)
{
    bool routes = cas_profile_route_help(home, parent, out);
    bool alias_route = cas_release_alias_route(selected, home, out, cap);
    return routes && alias_route;
}

static int cas_test_release2_profile(void)
{
    int failures = 0;
    TEST("release2 uses selected catalog and separate identity") {
        char home[PATH_MAX], dir[PATH_MAX + 64], marker[PATH_MAX + 96];
        char parent[PATH_MAX + 16], out[8192], value[64];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_release2") != NULL);
        ASSERT(snprintf(dir, sizeof(dir), "%s/ironwood-release2", home) > 0);
        ASSERT(snprintf(marker, sizeof(marker), "%s/.z23-research-profile", dir) > 0);
        ASSERT(snprintf(parent, sizeof(parent), "-datadir=%s", home) > 0);
        ASSERT(mkdir(dir, 0755) == 0 && chmod(dir, 0755) == 0);
        char *wrong[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood-release2",
            parent, (char *)"-testballotcatalog=0000000000000000000000000000000000000000000000000000000000000000",
            (char *)"-help", NULL};
        int wrong_rc = cas_run(wrong, home, out, sizeof(out));
        bool wrong_no_route = !strstr(out, "projected reducer route=");
        struct stat st;
        bool untouched = stat(dir, &st) == 0 && (st.st_mode & 0777) == 0755 &&
            access(marker, F_OK) != 0;
        char *selected[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood-release2",
            parent, (char *)"-testballotcatalog=bb447e1ae3827c976f4ff08a5b5ac7379fa486ce1bc13480f3e9db7e0dc733af",
            (char *)"-help", NULL};
        int selected_rc = cas_run(selected, home, out, sizeof(out));
        bool routes = cas_release_routes(selected, home, parent, out, sizeof(out));
        FILE *f = fopen(marker, "r");
        bool marked = f && fread(value, 1, sizeof value, f) ==
            strlen("z23-research-profile:ironwood-release2:v1\n");
        if (f) fclose(f);
        marked = marked && !memcmp(value, "z23-research-profile:ironwood-release2:v1\n",
            strlen("z23-research-profile:ironwood-release2:v1\n"));
        f = fopen(marker, "w");
        ASSERT(f != NULL && fputs("z23-research-profile:ironwood:v1\n", f) >= 0 && fclose(f) == 0);
        int foreign_rc = cas_run(selected, home, out, sizeof(out));
        (void)test_rm_rf_recursive(home);
        ASSERT(wrong_rc != 0 && untouched && wrong_no_route && selected_rc == 0 &&
               routes && marked && foreign_rc != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_research_concurrent_creation(void)
{
    int failures = 0;
    TEST("concurrent research directory initialization is exclusive") {
        char home[PATH_MAX], flag[PATH_MAX + 16], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research_concurrent") != NULL);
        int n = snprintf(flag, sizeof(flag), "-datadir=%s", home);
        ASSERT(n > 0 && (size_t)n < sizeof(flag));
        int gate[2];
        ASSERT(pipe(gate) == 0);
        pid_t children[2] = {-1, -1};
        for (size_t i = 0; i < 2; i++) {
            children[i] = fork();
            if (children[i] == 0) {
                close(gate[1]);
                char token;
                if (read(gate[0], &token, 1) != 1) _exit(2);
                char *argv[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
                                flag, (char *)"-testballotcatalog=0000000000000000000000000000000000000000000000000000000000000000",
                                (char *)"-help", NULL};
                _exit(cas_run(argv, home, out, sizeof(out)) == 0 ? 0 : 1);
            }
        }
        bool launched = children[0] > 0 && children[1] > 0;
        bool released = write(gate[1], "xx", 2) == 2;
        close(gate[1]);
        close(gate[0]);
        int successes = 0;
        for (size_t i = 0; i < 2; i++) {
            int status = 0;
            if (children[i] > 0 && waitpid(children[i], &status, 0) == children[i] &&
                WIFEXITED(status) && WEXITSTATUS(status) == 0)
                successes++;
        }
        char *restart[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
                           flag, (char *)"-testballotcatalog=0000000000000000000000000000000000000000000000000000000000000000",
                           (char *)"-help", NULL};
        int restart_rc = cas_run(restart, home, out, sizeof(out));
        (void)test_rm_rf_recursive(home);
        ASSERT(launched && released && successes >= 1 && restart_rc == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_research_import_refusals(void)
{
    int failures = 0;
    TEST("research profile refuses file sync and snapshot import before contact") {
        char home[PATH_MAX], flag[PATH_MAX + 16], blocks[PATH_MAX + 96], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research_import") != NULL);
        ASSERT(snprintf(flag, sizeof(flag), "-datadir=%s", home) > 0);
        ASSERT(snprintf(blocks, sizeof(blocks), "%s/ironwood-research/blocks", home) > 0);
        int listener = socket(AF_INET, SOCK_STREAM, 0);
        ASSERT(listener >= 0);
        struct sockaddr_in address = { .sin_family = AF_INET };
        address.sin_addr.s_addr = htonl(0x7f000002u);
        address.sin_port = 0;
        ASSERT(bind(listener, (const struct sockaddr *)&address, sizeof(address)) == 0);
        socklen_t address_len = sizeof(address);
        ASSERT(getsockname(listener, (struct sockaddr *)&address, &address_len) == 0);
        ASSERT(listen(listener, 2) == 0);
        char endpoint[64];
        ASSERT(snprintf(endpoint, sizeof(endpoint), "-filesync=127.0.0.2:%u",
                        (unsigned)ntohs(address.sin_port)) > 0);
        char *sync[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
                        flag, endpoint, (char *)"-testballotcatalog=0000000000000000000000000000000000000000000000000000000000000000", NULL};
        int sync_rc = cas_run(sync, home, out, sizeof(out));
        bool sync_refused = sync_rc != 0 &&
            strstr(out, "-filesync requires chain state unavailable on the Ironwood testnet") &&
            !strstr(out, "SHA3 File Sync");
        struct pollfd event = { .fd = listener, .events = POLLIN };
        bool no_contact = poll(&event, 1, 100) == 0;
        close(listener);
        char *snapshot[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
                            flag, (char *)"-load-snapshot-at-own-height=/no-snapshot",
                            (char *)"-testballotcatalog=0000000000000000000000000000000000000000000000000000000000000000", NULL};
        int snapshot_rc = cas_run(snapshot, home, out, sizeof(out));
        bool snapshot_refused = snapshot_rc != 0 &&
            strstr(out, "-load-snapshot-at-own-height requires chain state unavailable on the Ironwood testnet");
        struct stat st;
        bool no_blocks = stat(blocks, &st) != 0 && errno == ENOENT;
        (void)test_rm_rf_recursive(home);
        ASSERT(sync_refused && no_contact && snapshot_refused && no_blocks);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_research_private_directory(void)
{
    int failures = 0;
    TEST("research profile refuses linked directory before marker creation") {
        char home[PATH_MAX], target[PATH_MAX + 32], dir[PATH_MAX + 64];
        char marker[PATH_MAX + 96], flag[PATH_MAX + 16], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research_private") != NULL);
        ASSERT(snprintf(target, sizeof(target), "%s/target", home) > 0);
        ASSERT(snprintf(dir, sizeof(dir), "%s/ironwood-research", home) > 0);
        ASSERT(snprintf(marker, sizeof(marker), "%s/.z23-research-profile", target) > 0);
        ASSERT(snprintf(flag, sizeof(flag), "-datadir=%s", home) > 0);
        ASSERT(mkdir(target, 0700) == 0 && symlink(target, dir) == 0);
        /* Consent is supplied so that the one refusal left is the linked
         * directory, which the argument scan rejects before anything under
         * the datadir is read or written. */
        char *argv[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
                        flag, (char *)"-testballotcatalog=0000000000000000000000000000000000000000000000000000000000000000",
                        (char *)"-help", NULL};
        int rc = cas_run(argv, home, out, sizeof(out));
        struct stat st;
        bool no_marker = lstat(marker, &st) != 0 && errno == ENOENT;
        bool linked_refused = strstr(out, "Invalid or unsafe testnet profile invocation.") != NULL;
        (void)test_rm_rf_recursive(home);
        ASSERT(rc != 0 && no_marker && linked_refused);
        PASS();
    } _test_next:;
    return failures;
}

static bool cas_research_oneshot(char *const argv[], const char *home,
                                 const char *expected, char *out, size_t cap)
{
    int rc = cas_run(argv, home, out, cap);
    bool ok = rc == 0 && strstr(out, expected) &&
              strstr(out, "Backfill ZSLP: re-deriving");
    if (!ok) {
        size_t n = strlen(out);
        test_note("research boot rc=%d tail=%s", rc, out + (n > 1000 ? n - 1000 : 0));
    }
    return ok;
}

static bool cas_scratch_make(const char *home, const char *name, char *path, size_t cap)
{
    char file[PATH_MAX + 128];
    int n = snprintf(path, cap, "%s/ironwood-research/%s", home, name);
    int m = snprintf(file, sizeof file, "%s/file", path);
    if (n < 0 || (size_t)n >= cap || m < 0 || (size_t)m >= sizeof file ||
        mkdir(path, 0700) != 0) return false;
    FILE *f = fopen(file, "w");
    if (!f) return false;
    bool ok = fputs("scratch", f) >= 0;
    if (fclose(f) != 0) ok = false;
    return ok;
}

/* The tracked release ballot, by the digest a research node is pinned to. */
#define CAS_RESEARCH_BALLOT "bb447e1ae3827c976f4ff08a5b5ac7379fa486ce1bc13480f3e9db7e0dc733af"

static bool cas_write_bytes(const char *path, const void *bytes, size_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(bytes, 1, n, f) == n;
    if (fclose(f) != 0) ok = false;
    return ok;
}

static bool cas_research_mark(const char *dir)
{
    static const char marker[] = "z23-research-profile:ironwood:v1\n";
    char path[PATH_MAX + 96];
    int n = snprintf(path, sizeof path, "%s/.z23-research-profile", dir);
    if (mkdir(dir, 0700) != 0 || chmod(dir, 0700) != 0 ||
        n < 0 || (size_t)n >= sizeof path) return false;
    return cas_write_bytes(path, marker, sizeof marker - 1);
}

/* A marked, private research directory holding the release ballot under its
 * digest: the smallest datadir a research node can boot from. */
static bool cas_research_ballot_dir(const char *dir)
{
    char ballots[PATH_MAX + 64], path[PATH_MAX + 160], manifest[256];
    FILE *f = fopen("tests/fixtures/ironwood/selected-manifest.json", "rb");
    if (!f) return false;
    size_t n = fread(manifest, 1, sizeof manifest, f);
    bool ok = fclose(f) == 0 && n > 0 && n < sizeof manifest;
    int b = snprintf(ballots, sizeof ballots, "%s/ballots", dir);
    int p = snprintf(path, sizeof path, "%s/%s.json", ballots, CAS_RESEARCH_BALLOT);
    if (!ok || !cas_research_mark(dir) ||
        b < 0 || (size_t)b >= sizeof ballots || p < 0 || (size_t)p >= sizeof path ||
        mkdir(ballots, 0700) != 0) return false;
    return cas_write_bytes(path, manifest, n);
}

/* <home><suffix>: the dedicated research directory, prepared with the release
 * ballot, and the startup line that must name it. */
static bool cas_research_dir_ready(const char *home, const char *suffix,
                                   char *dir, size_t dir_cap,
                                   char *expected, size_t expected_cap)
{
    int n = snprintf(dir, dir_cap, "%s%s", home, suffix);
    int e = snprintf(expected, expected_cap, "datadir=%s", dir);
    return n > 0 && (size_t)n < dir_cap && e > 0 && (size_t)e < expected_cap &&
           cas_research_ballot_dir(dir);
}

static int cas_test_research_datadir(void)
{
    int failures = 0;
    TEST("research node uses a dedicated directory before startup") {
        char home[PATH_MAX], expected[PATH_MAX + 80], out[16384];
        char dedicated[PATH_MAX + 80];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_research") != NULL);
        /* The profile refuses to start without an explicitly pinned catalog,
         * so each dedicated directory holds the release ballot before launch. */
        bool ready = cas_research_dir_ready(home, "/.zclassic-c23-ironwood-research",
                                            dedicated, sizeof dedicated, expected, sizeof expected);
        char *argv[] = {(char *)CAS_BIN, (char *)"--testnet-profile=ironwood",
                        (char *)"-nolegacyimport", (char *)"-nobgvalidation",
                        (char *)"-backfill-zslp",
                        (char *)"-testballotcatalog=" CAS_RESEARCH_BALLOT, NULL};
        bool found = ready && cas_research_oneshot(argv, home, expected, out, sizeof(out));
        char parent_flag[PATH_MAX + 16];
        int p = snprintf(parent_flag, sizeof(parent_flag), "-datadir=%s", home);
        bool explicit_ready = cas_research_dir_ready(home, "/ironwood-research",
                                                     dedicated, sizeof dedicated,
                                                     expected, sizeof expected);
        char *explicit_argv[] = {(char *)CAS_BIN, (char *)"-testnet-profile=ironwood",
                                 parent_flag, (char *)"-nolegacyimport",
                                 (char *)"-backfill-zslp",
                                 (char *)"-testballotcatalog=" CAS_RESEARCH_BALLOT, NULL};
        bool explicit_found = p > 0 && (size_t)p < sizeof(parent_flag) && explicit_ready &&
                              cas_research_oneshot(explicit_argv, home, expected, out, sizeof(out));
        char scratch[PATH_MAX + 96], snapshot[PATH_MAX + 96];
        bool seeded = cas_scratch_make(home, "chainstate_import_tmp", scratch, sizeof scratch) &&
                      cas_scratch_make(home, ".legacy_ldb_snap", snapshot, sizeof snapshot);
        bool restart_found = cas_research_oneshot(explicit_argv, home, expected, out, sizeof(out));
        bool cleaned = access(scratch, F_OK) != 0 && access(snapshot, F_OK) != 0;
        (void)test_rm_rf_recursive(home);
        ASSERT(found && explicit_found && seeded && restart_found && cleaned);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int cas_test_unselected_marker_names(void)
{
    int failures = 0;
    TEST("unselected node refuses both research marker names; client remains usable") {
        char home[PATH_MAX], flag[PATH_MAX + 16], path[PATH_MAX + 64], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_unselected_markers") != NULL);
        snprintf(flag, sizeof(flag), "-datadir=%s", home);
        char *node[] = {(char *)CAS_BIN, flag, (char *)"-help", NULL};
        char *client[] = {(char *)CAS_BIN, flag, (char *)"discover", (char *)"help", NULL};
        ASSERT_EQ(cas_run(node, home, out, sizeof(out)), 0);
        const char *names[] = { ".z23-research-profile", ".z23-research-profile.pending" };
        for (size_t i = 0; i < 2; i++) {
            snprintf(path, sizeof(path), "%s/%s", home, names[i]);
            FILE *marker = fopen(path, "wb");
            ASSERT(marker != NULL && fclose(marker) == 0);
            ASSERT(cas_run(node, home, out, sizeof(out)) != 0 && strstr(out, "requires its selector"));
            ASSERT_EQ(cas_run(client, home, out, sizeof(out)), 0);
            ASSERT(unlink(path) == 0);
        }
        test_cleanup_tmpdir(home);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_addnode_file_warning(void)
{
    int failures = 0;
    TEST("CLI: the addnode file form is recognized without hiding typos") {
        char home[PATH_MAX];
        test_fmt_tmpdir(home, sizeof(home), "zcl_cas_addnode_file", "home");
        (void)test_ensure_tmproot();
        cas_mkdir_p(home);
        char *valid[] = {(char *)CAS_BIN, (char *)"-addnode-file=/tmp/peers", (char *)"-version", NULL};
        char *empty[] = {(char *)CAS_BIN, (char *)"-addnode-file=", (char *)"-version", NULL};
        char *bare[] = {(char *)CAS_BIN, (char *)"-addnode-file", (char *)"-version", NULL};
        char *typo[] = {(char *)CAS_BIN, (char *)"--addnode-file=/tmp/peers", (char *)"-version", NULL};
        char out[8192] = {0};
        ASSERT_EQ(cas_run(valid, home, out, sizeof(out)), 0);
        ASSERT(!cas_contains(out, "unrecognized flag"));
        memset(out, 0, sizeof(out));
        ASSERT_EQ(cas_run(empty, home, out, sizeof(out)), 0);
        ASSERT(cas_contains(out, "unrecognized flag"));
        memset(out, 0, sizeof(out));
        ASSERT_EQ(cas_run(bare, home, out, sizeof(out)), 0);
        ASSERT(cas_contains(out, "unrecognized flag '-addnode-file'"));
        memset(out, 0, sizeof(out));
        ASSERT_EQ(cas_run(typo, home, out, sizeof(out)), 0);
        ASSERT(cas_contains(out, "unrecognized flag '--addnode-file=/tmp/peers'"));
        test_cleanup_tmpdir(home);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_numeric_client_ports(void)
{
    int failures = 0;
    TEST("CLI: malformed client ports refuse before connecting") {
        static const char *const prefixes[] = {
            "-rpcport=", "-port=", "-httpsport=", "-fsport=",
        };
        static const char *const values[] = {
            "", "garbage", "123junk", " 123", "123 ",
            "2147483648", "18446744073709551616",
        };
        char home[PATH_MAX], flag[128], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_numeric_ports") != NULL);
        for (size_t p = 0; p < sizeof(prefixes) / sizeof(prefixes[0]); p++) {
            for (size_t v = 0; v < sizeof(values) / sizeof(values[0]); v++) {
                ASSERT(snprintf(flag, sizeof(flag), "%s%s", prefixes[p], values[v]) > 0);
                char *argv[] = {(char *)CAS_BIN, flag, (char *)"status", NULL};
                memset(out, 0, sizeof(out));
                ASSERT_EQ(cas_run(argv, home, out, sizeof(out)), ZCL_COMMAND_EXIT_INVALID);
                ASSERT(strstr(out, "Invalid client port") != NULL);
                ASSERT(strstr(out, "CONNECT_") == NULL);
            }
        }
        static const char *const bounds[] = {
            "-rpcport=0", "-rpcport=-1", "-rpcport=65536",
            "-port=-1", "-port=65536", "-fsport=-1", "-fsport=65536",
            "-httpsport=-2147483649",
        };
        for (size_t i = 0; i < sizeof(bounds) / sizeof(bounds[0]); i++) {
            char *argv[] = {(char *)CAS_BIN, (char *)bounds[i], (char *)"status", NULL};
            memset(out, 0, sizeof(out));
            ASSERT_EQ(cas_run(argv, home, out, sizeof(out)), ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(out, "Invalid client port") != NULL);
        }
        test_cleanup_tmpdir(home);
        PASS();
    } _test_next:;
    return failures;
}

static int cas_test_standalone_numeric_ports(void)
{
    int failures = 0;
    TEST("standalone CLI: invalid ports refuse and valid endpoints reach cookie lookup") {
        static const char *const values[] = {
            "", "garbage", "123junk", " 123", "123 ", "-1", "0",
            "65536", "2147483648", "18446744073709551616", "+1", "65535",
        };
        char home[PATH_MAX], flag[128], out[8192];
        ASSERT(cas_file_exists(CAS_STANDALONE_BIN));
        ASSERT(cas_file_mtime(CAS_STANDALONE_BIN) >= cas_file_mtime("engine/entry/cli.c"));
        ASSERT(cas_file_mtime(CAS_STANDALONE_BIN) >= cas_file_mtime("platform/modules/util/include/util/parse_num.h"));
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_standalone_ports") != NULL);
        cas_exec_path = CAS_STANDALONE_BIN;
        for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
            ASSERT(snprintf(flag, sizeof(flag), "-rpcport=%s", values[i]) > 0);
            char *argv[] = {(char *)CAS_STANDALONE_BIN, flag, (char *)"getblockcount", NULL};
            memset(out, 0, sizeof(out));
            ASSERT_EQ(cas_run(argv, home, out, sizeof(out)), 1);
            if (i < 10) ASSERT(strstr(out, "Invalid RPC port") != NULL);
            else ASSERT(strstr(out, "Cannot read cookie") != NULL);
            ASSERT(strstr(out, "Cannot connect") == NULL);
        }
        test_cleanup_tmpdir(home);
        PASS();
    } _test_next:;
    cas_exec_path = NULL;
    return failures;
}

static int cas_test_numeric_port_endpoints(void)
{
    int failures = 0;
    TEST("CLI: numeric port endpoints reach native discovery without network") {
        static const char *const flags[] = {
            "-rpcport=+1", "-rpcport=65535", "-port=+1", "-port=65535",
            "-httpsport=+1", "-httpsport=65535", "-fsport=+1", "-fsport=65535",
            "-port=0", "-fsport=0", "-httpsport=-1", "-httpsport=65536",
            "-httpsport=-2147483648", "-httpsport=2147483647",
        };
        char home[PATH_MAX], datadir[PATH_MAX + 16], out[32768];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_port_endpoints") != NULL);
        ASSERT(snprintf(datadir, sizeof(datadir), "-datadir=%s", home) > 0);
        for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
            char *argv[] = {(char *)CAS_BIN, datadir, (char *)flags[i],
                            (char *)"discover", (char *)"help", NULL};
            memset(out, 0, sizeof(out));
            ASSERT_EQ(cas_run(argv, home, out, sizeof(out)), 0);
            ASSERT(strstr(out, "Invalid client port") == NULL);
            ASSERT(strstr(out, "CONNECT_") == NULL);
        }
        test_cleanup_tmpdir(home);
        PASS();
    } _test_next:;
    return failures;
}

static bool cas_fixture_empty(const char *home)
{
    struct platform_directory_list dirs = {0}, files = {0};
    bool ok = platform_directory_list_children_sorted(home, &dirs, &files);
    ok = ok && dirs.count == 0 && files.count == 0;
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
    return ok;
}

static int cas_test_numeric_offline_modes(void)
{
    int failures = 0;
    TEST("CLI: invalid mint height leaves its isolated HOME empty") {
        static const char *const bad[] = {
            "", "garbage", "12junk", " 12", "12 ", "-1",
            "2147483648", "18446744073709551616",
        };
        char home[PATH_MAX], height[128], out[8192];
        ASSERT(test_mkdtemp(home, sizeof(home), "cas_numeric_offline") != NULL);
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ASSERT(snprintf(height, sizeof(height), "--height=%s", bad[i]) > 0);
            char *mint[] = {(char *)CAS_BIN, (char *)"--mintutxocommitment",
                            height, (char *)"--height=0", NULL};
            memset(out, 0, sizeof(out));
            ASSERT_EQ(cas_run(mint, home, out, sizeof(out)), 1);
            ASSERT(strstr(out, "Invalid checkpoint height") != NULL);
            ASSERT(cas_fixture_empty(home));
        }
        test_cleanup_tmpdir(home);
        PASS();
    } _test_next:;
    return failures;
}

int test_cli_argv_strict(void)
{
    int failures = 0;

#if !defined(_WIN32)
    failures += cas_test_capture_evidence();
    failures += cas_test_capture_withheld();
    failures += cas_test_daemon_evidence();
    failures += cas_test_signal_evidence();
    failures += cas_test_daemon_timeout_evidence();
    failures += cas_test_daemon_read_error_classification();
    failures += cas_test_daemon_invalid_poll();
    failures += cas_test_daemon_natural_exit();
#endif

    if (cas_dev_bin_fresh())
        failures += cas_test_machine_boot_skips_service();
    else
        printf("SKIP (cli_argv_strict: %s missing or stale for the "
               "service-lookup case)\n", CAS_DEV_BIN);

    if (!cas_file_exists(CAS_BIN)) {
        printf("SKIP (cli_argv_strict: %s not built — run `make` to "
               "build it)\n", CAS_BIN);
        return failures;
    }
    const char *stale_path = NULL;
    if (!cas_bin_is_fresh(&stale_path)) {
        printf("SKIP (cli_argv_strict: %s is stale — newer source: %s — "
               "run `make` to rebuild)\n", CAS_BIN,
               stale_path ? stale_path : "(unknown)");
        return failures;
    }

    failures += cas_test_unsupported_profile();
    failures += cas_test_numeric_client_ports();
    failures += cas_test_standalone_numeric_ports();
    failures += cas_test_numeric_port_endpoints();
    failures += cas_test_numeric_offline_modes();
    failures += cas_test_profile_config();
#if !defined(_WIN32)
    failures += cas_test_filesync_endpoint();
    failures += cas_test_research_refusals();
    failures += cas_test_research_unmarked_refuses();
    failures += cas_test_research_direct_refuses();
    failures += cas_test_research_reordered_direct();
    failures += cas_test_research_bench_dispatch();
    failures += cas_test_research_nonclient_dispatch();
    failures += cas_test_research_client_aliases();
    failures += cas_test_research_method_order();
    failures += cas_test_research_selector_case();
    failures += cas_test_research_marker_guards();
    failures += cas_test_research_empty_mode();
    failures += cas_test_release2_profile();
    failures += cas_test_research_private_directory();
    failures += cas_test_research_concurrent_creation();
    failures += cas_test_research_import_refusals();
    failures += cas_test_research_datadir();
#endif
    failures += cas_test_unselected_marker_names();
    failures += cas_test_observed_incident_refuses();
    failures += cas_test_double_dash_datadir_refuses();
#if !defined(_WIN32)
    failures += cas_test_tasks_profile();
#endif
    failures += cas_test_double_dash_targets_accepted();
    failures += cas_test_missing_value_refuses();
    failures += cas_test_typo_after_command_word_refuses();
    failures += cas_test_mesh_aliases_and_tunnel_port();
    failures += cas_test_bare_status_still_works();
    failures += cas_test_native_param_conventions_unaffected();
    failures += cas_test_extended_transaction_catalog_fits();
    failures += cas_test_extended_transaction_guide_fits();
    failures += cas_test_daemon_mode_tolerant_and_warns();
#if !defined(_WIN32)
    failures += cas_test_public_source_record_refuses();
#endif
    failures += cas_test_explicit_bind_failure_exits();
    failures += cas_test_noisetransport_is_recognized();
    failures += cas_test_addnode_file_warning();
    failures += cas_test_overlong_datadir_refuses();
    failures += cas_test_overlong_home_default_refuses();
    failures += cas_test_zcl_rpc_overlong_datadir_refuses();

    return failures;
}

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: bounded non-interactive ssh subprocess runner, kex probe, and
 * JSON stdout/stderr capture helpers. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "command/native_command.h"
#include "platform/clock.h"
#include "platform/pipe_compat.h"
#include "json/json.h"
#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
extern char **environ;
#include <sys/wait.h>
#include <unistd.h>
#endif

/* One captured child stream: at most SSHRUN_CAPTURE_MAX bytes are kept,
 * anything past that is drained and discarded so a full pipe can never
 * block the child, with `truncated` reporting the cut. */
#define SSHRUN_CAPTURE_MAX 65536

/* One receipt line: both captured streams, the echoed command, the echoed
 * user@host and the fixed fields each escape to at most six JSON bytes. */
#define SSHRUN_TEXT_MAX (12u * SSHRUN_CAPTURE_MAX + 6u * ZCL_HOST_SSH_COMMAND_MAX + 4096u)

/* The dry-run report is platform-independent, so its text buffer is too. */
static char sshrun_exec_text[SSHRUN_TEXT_MAX];

#if defined(__linux__) || defined(__APPLE__)
static const char sshrun_kex_alt[] = "mlkem768x25519-sha256";
static const char sshrun_kex_pin[] = "sntrup761x25519-sha512@openssh.com";

static void sshrun_kex_lines(char *text, bool *hybrid, bool *pinned)
{
    for (char *line = text; *line;) {
        char *end = strchr(line, '\n');
        if (end) *end = '\0';
        if (!strcmp(line, sshrun_kex_alt)) *hybrid = true;
        if (!strcmp(line, sshrun_kex_pin)) *pinned = true;
        if (!end) break;
        line = end + 1;
    }
}

static bool sshrun_probe_reaped(pid_t seen, pid_t child)
{
    return seen == child || (seen < 0 && errno == ECHILD);
}

/* Only the probe PID is signalled, after waitpid establishes child custody.
 * Never signal a process group: ssh inherits the invoking CLI's group. */
static bool sshrun_probe_reap(pid_t child, bool reaped)
{
    if (reaped) return true;
    int status;
    pid_t seen = waitpid(child, &status, WNOHANG);
    if (sshrun_probe_reaped(seen, child)) return true;
    if (seen < 0 && errno != EINTR) return false;
    if (kill(child, SIGKILL) < 0 && errno != ESRCH) return false;
    int64_t end = clock_now_monotonic_ns() + INT64_C(2000000000);
    for (unsigned attempt = 0; attempt < 400 && clock_now_monotonic_ns() < end; attempt++) {
        seen = waitpid(child, &status, WNOHANG);
        if (sshrun_probe_reaped(seen, child)) return true;
        if (seen < 0 && errno != EINTR) return false;
        (void)poll(NULL, 0, 5);
    }
    return false;
}

static bool sshrun_probe_spawn(const char *ssh, int read_fd, int write_fd, pid_t *child)
{
    posix_spawn_file_actions_t actions;
    int rc = posix_spawn_file_actions_init(&actions);
    if (rc != 0) { errno = rc; return false; }
    rc = posix_spawn_file_actions_addclose(&actions, read_fd);
    if (rc == 0) rc = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    if (rc == 0) rc = posix_spawn_file_actions_adddup2(&actions, write_fd, 1);
    if (rc == 0) rc = posix_spawn_file_actions_addclose(&actions, write_fd);
    if (rc == 0) rc = posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0);
    char *const argv[] = {(char *)"ssh", (char *)"-Q", (char *)"kex", NULL};
    if (rc == 0) rc = posix_spawn(child, ssh, &actions, NULL, argv, environ);
    (void)posix_spawn_file_actions_destroy(&actions);
    if (rc != 0) { errno = rc; return false; }
    return true;
}

struct sshrun_probe_output { char text[16384]; size_t used; bool eof; };
static bool sshrun_probe_read(int fd, struct sshrun_probe_output *out)
{
    ssize_t got = read(fd, out->text + out->used, sizeof(out->text) - 1 - out->used);
    if (got > 0) {
        if (memchr(out->text + out->used, 0, (size_t)got)) return false;
        out->used += (size_t)got;
        return out->used < sizeof(out->text) - 1;
    }
    if (got == 0) { out->eof = true; return true; }
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static bool sshrun_probe_collect(pid_t child, int fd, struct sshrun_probe_output *out, bool *reaped)
{
    int status = 0;
    int64_t end = clock_now_monotonic_ns() + INT64_C(2000000000);
    for (unsigned attempt = 0; attempt < 2000 && clock_now_monotonic_ns() < end; attempt++) {
        if (!out->eof && !sshrun_probe_read(fd, out)) return false;
        if (!*reaped) {
            pid_t seen = waitpid(child, &status, WNOHANG);
            if (seen == child) *reaped = true;
            else if (seen < 0 && errno != EINTR) return false;
        }
        if (*reaped && out->eof) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        (void)poll(NULL, 0, 1);
    }
    return false;
}

struct sshrun_exec_stream {
    char text[SSHRUN_CAPTURE_MAX + 1];
    size_t used;
    bool eof, truncated;
};

struct sshrun_exec_observation {
    bool reaped, exit_observed, timed_out;
    int status;
};

static struct sshrun_exec_stream sshrun_exec_out, sshrun_exec_err;

/* Keep action sources above stdio even when the caller closed stdio, the
 * same F_DUPFD_CLOEXEC discipline the kex probe uses. */
static void sshrun_exec_pipe_drop(int pipefd[2])
{
    if (pipefd[0] >= 0) close(pipefd[0]);
    if (pipefd[1] >= 0) close(pipefd[1]);
    pipefd[0] = pipefd[1] = -1;
}

/* The read end stays nonblocking for poll. The write end must block: a
 * nonblocking stdout makes a normal child fail with EAGAIN once the pipe
 * fills, instead of waiting while this process drains it. */
static bool sshrun_write_blocking(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) == 0;
}

static bool sshrun_exec_pipes(int out_pipe[2], int err_pipe[2], int *out_write, int *err_write)
{
    if (platform_pipe_cloexec_nonblock(out_pipe) != 0) return false;
    if (!sshrun_write_blocking(out_pipe[1])) {
        sshrun_exec_pipe_drop(out_pipe);
        return false;
    }
    if (platform_pipe_cloexec_nonblock(err_pipe) != 0) {
        sshrun_exec_pipe_drop(out_pipe);
        err_pipe[0] = err_pipe[1] = -1;
        return false;
    }
    if (!sshrun_write_blocking(err_pipe[1])) {
        sshrun_exec_pipe_drop(out_pipe);
        sshrun_exec_pipe_drop(err_pipe);
        return false;
    }
    *out_write = fcntl(out_pipe[1], F_DUPFD_CLOEXEC, 3);
    *err_write = *out_write >= 0 ? fcntl(err_pipe[1], F_DUPFD_CLOEXEC, 3) : -1;
    if (*out_write < 0 || *err_write < 0) {
        if (*out_write >= 0) close(*out_write);
        *out_write = *err_write = -1;
        sshrun_exec_pipe_drop(out_pipe);
        sshrun_exec_pipe_drop(err_pipe);
        return false;
    }
    close(out_pipe[1]);
    close(err_pipe[1]);
    out_pipe[1] = err_pipe[1] = -1;
    return true;
}

/* stdin is /dev/null, stdout and stderr land in their own capture pipes,
 * and the parent's pipe ends never leak into the child. */
static bool sshrun_exec_spawn(const char *ssh, const struct zcl_native_host_shell_argv *plan,
    int out_read, int out_write, int err_read, int err_write, pid_t *child)
{
    posix_spawn_file_actions_t actions;
    int rc = posix_spawn_file_actions_init(&actions);
    if (rc != 0) { errno = rc; return false; }
    rc = posix_spawn_file_actions_addclose(&actions, out_read);
    if (rc == 0) rc = posix_spawn_file_actions_addclose(&actions, err_read);
    if (rc == 0) rc = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    if (rc == 0) rc = posix_spawn_file_actions_adddup2(&actions, out_write, 1);
    if (rc == 0) rc = posix_spawn_file_actions_addclose(&actions, out_write);
    if (rc == 0) rc = posix_spawn_file_actions_adddup2(&actions, err_write, 2);
    if (rc == 0) rc = posix_spawn_file_actions_addclose(&actions, err_write);
    if (rc == 0) rc = posix_spawn(child, ssh, &actions, NULL, (char *const *)plan->argv, environ);
    (void)posix_spawn_file_actions_destroy(&actions);
    if (rc != 0) { errno = rc; return false; }
    return true;
}

/* One read per readable poll wakeup: level-triggered poll calls this again
 * while data remains, so a single bounded read cannot stall the drain. */
static void sshrun_exec_drain(int fd, struct sshrun_exec_stream *stream)
{
    if (stream->eof) return;
    char overflow[4096];
    bool capturing = stream->used < SSHRUN_CAPTURE_MAX;
    char *sink = capturing ? stream->text + stream->used : overflow;
    size_t room = capturing ? SSHRUN_CAPTURE_MAX - stream->used : sizeof overflow;
    ssize_t got = read(fd, sink, room);
    if (got > 0) {
        if (capturing) stream->used += (size_t)got;
        else stream->truncated = true;
        return;
    }
    if (got == 0) { stream->eof = true; return; }
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return;
    /* A hard read error ends the stream; the receipt keeps what was captured. */
    stream->eof = true;
}

static void sshrun_exec_reap_attempt(pid_t child, struct sshrun_exec_observation *obs)
{
    if (obs->reaped) return;
    int status = 0;
    pid_t seen = waitpid(child, &status, WNOHANG);
    if (seen == child) {
        obs->reaped = true; obs->exit_observed = true; obs->status = status;
    } else if (seen < 0 && errno == ECHILD) {
        obs->reaped = true;
    }
}

/* Poll both pipes until both hit EOF and the child exits, or the deadline
 * passes. An ended stream leaves the poll set (poll ignores fd -1) so a
 * half-closed pipe pair cannot spin the loop. */
static void sshrun_exec_collect(pid_t child, int out_fd, int err_fd, int timeout_s,
    struct sshrun_exec_observation *obs)
{
    struct pollfd fds[2] = {{.fd = out_fd, .events = POLLIN}, {.fd = err_fd, .events = POLLIN}};
    int64_t deadline = clock_now_monotonic_ns() + (int64_t)timeout_s * INT64_C(1000000000);
    while (!(sshrun_exec_out.eof && sshrun_exec_err.eof && obs->reaped)) {
        if (clock_now_monotonic_ns() >= deadline) { obs->timed_out = true; return; }
        fds[0].fd = sshrun_exec_out.eof ? -1 : out_fd;
        fds[1].fd = sshrun_exec_err.eof ? -1 : err_fd;
        (void)poll(fds, 2, 100);
        if (fds[0].revents) sshrun_exec_drain(out_fd, &sshrun_exec_out);
        if (fds[1].revents) sshrun_exec_drain(err_fd, &sshrun_exec_err);
        sshrun_exec_reap_attempt(child, obs);
    }
}

/* The full bounded observation: pipes, spawn, capture, reap. On a timeout
 * only the ssh child itself is ever signalled, and its reap stays bounded. */
static bool sshrun_exec_observe(const char *ssh, const struct zcl_native_host_shell_argv *plan,
    int timeout_s, struct sshrun_exec_observation *obs)
{
    memset(obs, 0, sizeof(*obs));
    memset(&sshrun_exec_out, 0, sizeof(sshrun_exec_out));
    memset(&sshrun_exec_err, 0, sizeof(sshrun_exec_err));
    int out_pipe[2] = {-1, -1}, err_pipe[2] = {-1, -1};
    int out_write = -1, err_write = -1;
    pid_t child = -1;
    bool ok = sshrun_exec_pipes(out_pipe, err_pipe, &out_write, &err_write);
    if (!ok) fprintf(stderr, "error=HOST_SHELL_EXEC_PIPES_FAILED errno=%d\n", errno);
    if (ok) {
        ok = sshrun_exec_spawn(ssh, plan, out_pipe[0], out_write, err_pipe[0], err_write, &child);
        if (!ok) fprintf(stderr, "error=HOST_SHELL_EXEC_SPAWN_FAILED errno=%d\n", errno);
        if (out_write >= 0) close(out_write);
        if (err_write >= 0) close(err_write);
    }
    if (ok) {
        sshrun_exec_collect(child, out_pipe[0], err_pipe[0], timeout_s, obs);
        ok = sshrun_probe_reap(child, obs->reaped);
        if (!ok)
            fprintf(stderr, "error=HOST_SHELL_EXEC_REAP_FAILED pid=%ld errno=%d\n", (long)child, errno);
    }
    if (out_pipe[0] >= 0) close(out_pipe[0]);
    if (err_pipe[0] >= 0) close(err_pipe[0]);
    return ok;
}

static int sshrun_exec_exit_code(const struct sshrun_exec_observation *obs)
{
    if (!obs->exit_observed) return -1;
    if (WIFEXITED(obs->status)) return WEXITSTATUS(obs->status);
    if (WIFSIGNALED(obs->status)) return 128 + WTERMSIG(obs->status);
    return -1;
}

/* NUL bytes cannot travel in a JSON string: each becomes a question mark so
 * no captured byte is silently dropped. */
static void sshrun_exec_sanitize(struct sshrun_exec_stream *stream)
{
    stream->text[stream->used] = '\0';
    for (size_t i = 0; i < stream->used; ++i)
        if (stream->text[i] == '\0') stream->text[i] = '?';
}

static bool sshrun_exec_receipt(struct json_value *out, const char *user, const char *host,
    const char *command, int exit_code, bool timed_out, int64_t duration_ms)
{
    json_set_object(out);
    return json_push_kv_str(out, "schema", "zcl.device.host.shell.exec.v1") &&
        json_push_kv_bool(out, "non_interactive", true) &&
        json_push_kv_str(out, "user", user) && json_push_kv_str(out, "host", host) &&
        json_push_kv_str(out, "command", command) &&
        json_push_kv_int(out, "exit_code", exit_code) &&
        json_push_kv_bool(out, "timed_out", timed_out) &&
        json_push_kv_int(out, "duration_ms", duration_ms);
}

static bool sshrun_exec_stream_fields(struct json_value *out)
{
    return json_push_kv_str(out, "stdout", sshrun_exec_out.text) &&
        json_push_kv_str(out, "stderr", sshrun_exec_err.text) &&
        json_push_kv_bool(out, "stdout_truncated", sshrun_exec_out.truncated) &&
        json_push_kv_bool(out, "stderr_truncated", sshrun_exec_err.truncated);
}

static bool sshrun_exec_write(size_t length)
{
    return length > 0 && length < sizeof(sshrun_exec_text) &&
        printf("%s\n", sshrun_exec_text) > 0 && fflush(stdout) == 0;
}

static int sshrun_exec_emit(const char *user, const char *host, const char *command,
    int exit_code, bool timed_out, int64_t duration_ms)
{
    sshrun_exec_sanitize(&sshrun_exec_out);
    sshrun_exec_sanitize(&sshrun_exec_err);
    struct json_value out = {0};
    bool ok = sshrun_exec_receipt(&out, user, host, command, exit_code, timed_out, duration_ms) &&
        sshrun_exec_stream_fields(&out);
    size_t length = ok ? json_write(&out, sshrun_exec_text, sizeof(sshrun_exec_text)) : 0;
    json_free(&out);
    ok = ok && sshrun_exec_write(length);
    if (!ok) fprintf(stderr, "error=HOST_SHELL_EXEC_RECEIPT_FAILED\n");
    return ok ? 0 : 1;
}
#endif

/* Probe output, process completion and failure cleanup all have finite bounds. */
bool zcl_native_device_host_ssh_kex_probe(const char *ssh, bool *hybrid, bool *pinned)
{
    *hybrid = *pinned = false;
#if defined(__linux__) || defined(__APPLE__)
    int pipefd[2] = {-1, -1};
    if (platform_pipe_cloexec_nonblock(pipefd) != 0) return false;
    if (!sshrun_write_blocking(pipefd[1])) {
        close(pipefd[0]);
        close(pipefd[1]);
        return false;
    }
    /* Keep action sources above stdio even when the caller closed stdio. */
    int output = fcntl(pipefd[1], F_DUPFD_CLOEXEC, 3);
    close(pipefd[1]);
    if (output < 0) { close(pipefd[0]); return false; }
    pid_t child = -1;
    bool spawned = sshrun_probe_spawn(ssh, pipefd[0], output, &child);
    close(output);
    if (!spawned) { close(pipefd[0]); return false; }
    struct sshrun_probe_output out = {0}; bool reaped = false;
    bool ok = sshrun_probe_collect(child, pipefd[0], &out, &reaped);
    close(pipefd[0]);
    if (!sshrun_probe_reap(child, reaped)) {
        fprintf(stderr, "error=HOST_SHELL_PROBE_REAP_FAILED pid=%ld errno=%d\n", (long)child, errno);
        return false;
    }
    if (!ok) return false;
    sshrun_kex_lines(out.text, hybrid, pinned);
    return true;
#else
    (void)ssh; return false;
#endif
}

int zcl_native_device_host_ssh_run_dry_run(const struct zcl_native_host_shell_argv *plan,
    const struct zcl_native_host_shell_argv *alt_plan, const char *ssh, int timeout_s)
{
    struct json_value out = {0};
    bool ok = zcl_native_device_host_shell_json(plan, alt_plan, ssh, &out) &&
        json_push_kv_bool(&out, "non_interactive", true) &&
        json_push_kv_int(&out, "timeout_s", timeout_s);
    size_t length = ok ? json_write(&out, sshrun_exec_text, sizeof(sshrun_exec_text)) : 0;
    json_free(&out);
    ok = ok && length > 0 && length < sizeof(sshrun_exec_text) &&
        printf("%s\n", sshrun_exec_text) > 0 && fflush(stdout) == 0;
    return ok ? ZCL_COMMAND_EXIT_OK : ZCL_COMMAND_EXIT_INTERNAL;
}

int zcl_native_device_host_ssh_run_exec(const struct zcl_native_host_shell_argv *plan, const char *ssh,
    const char *user, const char *host, const char *command, int timeout_s)
{
#if defined(__linux__) || defined(__APPLE__)
    if (!plan || !plan->argc || !ssh || !user || !host || !command ||
        timeout_s < 1 || timeout_s > ZCL_HOST_SSH_TIMEOUT_MAX_S) {
        fprintf(stderr, "error=HOST_SHELL_EXEC_INPUT_REFUSED\n");
        return ZCL_COMMAND_EXIT_INVALID;
    }
    int64_t start = clock_now_monotonic_ns();
    struct sshrun_exec_observation obs;
    if (!sshrun_exec_observe(ssh, plan, timeout_s, &obs)) return ZCL_COMMAND_EXIT_FAILED;
    int64_t duration_ms = (clock_now_monotonic_ns() - start) / INT64_C(1000000);
    int exit_code = sshrun_exec_exit_code(&obs);
    int emitted = sshrun_exec_emit(user, host, command, exit_code, obs.timed_out, duration_ms);
    return emitted == 0 && !obs.timed_out && exit_code == 0 ? ZCL_COMMAND_EXIT_OK : ZCL_COMMAND_EXIT_FAILED;
#else
    (void)plan; (void)ssh; (void)user; (void)host; (void)command; (void)timeout_s;
    fprintf(stderr, "error=HOST_SHELL_UNSUPPORTED platform=unqualified\n");
    return ZCL_COMMAND_EXIT_BLOCKED;
#endif
}

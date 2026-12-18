/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * spawn — no-shell process-launch primitives (Rung 0 of the os-substrate
 * plan, docs/work/os-substrate-plan.md §1). Every popen()/system("... &")
 * site in the tree is designed to be migrated onto these two calls: no
 * `/bin/sh -c` is ever invoked by either — a relative argv[0] is resolved
 * via execvp's own PATH search. An absolute argv[0] is passed to execv:
 * execvp still runs /bin/sh when execve returns ENOEXEC. A caller-supplied
 * string never passes through shell metacharacter expansion.
 *
 * `zcl_spawn_detached()` — fire-and-forget launch (double-fork + setsid),
 * for the sites that today do `system("nohup ... &")` /
 * `fork()+execlp()+return-without-waiting`.
 *
 * `zcl_spawn_detached_input()` — the same detached launch, with one bounded
 * byte string delivered to the child's stdin. Sensitive presentation payloads
 * belong here rather than argv, where process listings can expose them.
 *
 * `zcl_spawn_capture()` — synchronous launch that captures stdout, for the
 * sites that today do `popen(cmd, "r")`.
 *
 * ── SA_NOCLDWAIT ─────────────────────────────────────────────────────────
 * platform/modules/util/src/alerts.c:287-291 (`alerts_init()`) installs SIGCHLD with
 * `SA_NOCLDWAIT` process-wide, to suppress zombies from its own
 * fire-and-forget `curl` launch (alerts.c:77-95, sink_webhook()). That
 * disposition affects every fork() in the process, including the ones
 * below: once installed, this process's zombies are auto-reaped by the
 * kernel and a subsequent `waitpid()` call legitimately fails `ECHILD`
 * ("no such child") even though the child ran and produced output. Both
 * functions below tolerate that: they treat a captured/logged result as
 * valid on `ECHILD` and document "exit status unknown under SA_NOCLDWAIT"
 * rather than treating it as a launch failure. Once every `system()`/
 * `popen()` site in the tree (including alerts.c itself) has migrated onto
 * this header, alerts.c's SA_NOCLDWAIT install goes away and this
 * tolerance becomes dead-but-harmless defensive code — that migration is a
 * later lane's job, not this file's.
 *
 * ── fork() in a threaded process ────────────────────────────────────────
 * The node is multi-threaded. Per POSIX, after fork() the child has only
 * ONE thread (a clone of the caller) and any lock held by another thread
 * at fork time is never released in the child — so only async-signal-safe
 * calls are safe between fork() and exec()/_exit(). Both functions below
 * keep that contract: the only calls made in the child before exec (or
 * before _exit() on exec failure) are async-signal-safe ones — dup2(),
 * open(), close(), setsid(), execvp(), _exit(). No malloc, no fprintf, no
 * mutex, no LOG_* macro runs in the child. Keep it that way when editing
 * this file.
 */

#ifndef ZCL_UTIL_SPAWN_H
#define ZCL_UTIL_SPAWN_H

#include "util/result.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Launch argv[0] detached from the current process: double-fork + setsid()
 * so the grandchild is reparented to init/subreaper and can NEVER become a
 * zombie of this process, regardless of this process's SIGCHLD disposition
 * (SIG_DFL, SA_NOCLDWAIT, or a handler). No shell is invoked — a relative
 * argv[0] is resolved via execvp(). An absolute argv[0] uses execv().
 *
 * argv       — NULL-terminated argument vector; argv[0] is the program.
 *              Must not be NULL and must have at least one element.
 * log_path   — if non-NULL, the grandchild's stdout+stderr are opened
 *              O_APPEND onto this path (created 0600 if missing); if NULL,
 *              both are redirected to /dev/null. Stdin is always /dev/null.
 *
 * Returns ZCL_OK once the grandchild has been launched (its own exit
 * status is never observable by design — that is the point of "detached").
 * Returns a ZCL_ERR on a failure that is detected before the fire-and-
 * forget hand-off completes (bad argv, fork() failure, or a confirmed
 * grandchild exec failure relayed back through a pipe).
 *
 * The intermediate (first) child is reaped by an immediate waitpid() in
 * the caller; that waitpid() tolerates ECHILD (see file header). */
struct zcl_result zcl_spawn_detached(const char *const argv[],
                                      const char *log_path);

/* Upper bound for zcl_spawn_detached_input()'s one-shot stdin payload. */
#define ZCL_SPAWN_INPUT_MAX (64u * 1024u)

/* Launch exactly like zcl_spawn_detached(), but connect the grandchild's stdin
 * to a private local stream and deliver input[0..input_len) before returning.
 * The bytes are never placed in argv, an environment variable, or the log.
 * A socketpair plus MSG_NOSIGNAL is used so a child that exits before reading
 * cannot terminate the parent with SIGPIPE. input_len is bounded by
 * ZCL_SPAWN_INPUT_MAX; input may be NULL only when input_len is zero. */
struct zcl_result zcl_spawn_detached_input(const char *const argv[],
                                            const void *input,
                                            size_t input_len,
                                            const char *log_path);

/* Launch argv[0], capture its stdout into buf, and wait for it to exit or
 * for timeout_ms to elapse. The same deadline and cancellation callback remain
 * active after stdout EOF until the child exits. No shell is invoked — same
 * argv[0] contract as zcl_spawn_detached() (execv when argv[0] is absolute).
 * Stdin is /dev/null; stderr is NOT
 * captured (redirected to /dev/null) so buf holds stdout only, matching
 * popen(cmd, "r")'s contract at every site this replaces. Windows searches
 * PATH for bare executable names, launches with NUL stdin and stderr, and
 * contains the process and its descendants in a kill-on-close Job Object.
 * Windows reports -1 on launch or transport failure and otherwise returns
 * the observed Win32 exit code converted to int.
 *
 * argv       — NULL-terminated argument vector; argv[0] is the program.
 * buf/cap    — output buffer; always NUL-terminated on return (truncated
 *              at cap-1 bytes if the child writes more). cap must be >= 1.
 * timeout_ms — if > 0, the child is killed (SIGKILL) and reaped if it has
 *              not exited by the deadline; the bytes captured so far are
 *              still returned in buf. <= 0 means no timeout (wait
 *              indefinitely while the direct child remains alive). Once
 *              that child exits, an inherited writer gets at most a short
 *              drain window before the original process group is retired.
 *              A descendant that creates another session is outside this
 *              process-group contract and still loses the captured pipe when
 *              the parent closes it.
 *
 * Returns the child's exit status (0-255) when a trustworthy waitpid()
 * result was obtained. Returns 0 when waitpid() fails ECHILD (see the
 * SA_NOCLDWAIT note in the file header) — the captured output is still
 * valid in that case; the caller simply cannot distinguish "exit 0" from
 * "exit status unknown". Returns -1 on a launch failure detected before
 * any output could be captured (bad argv, fork() failure, pipe() failure)
 * — buf is set to an empty string in that case. */
int zcl_spawn_capture(const char *const argv[], char *buf, size_t cap,
                       int timeout_ms);

/* Exact binary stdout from a trusted local program. cap counts payload bytes;
 * no terminator is appended. Success requires EOF, observed exit zero, and no
 * overflow or transport error within a positive deadline. Partial bytes never
 * qualify as success. This grants no sandbox or downloaded-code authority. */
struct zcl_spawn_binary_observation {
    size_t output_len;
    bool overflow;
    bool eof;
    bool timed_out;
    bool exit_observed;
    int exit_code;
};
struct zcl_result zcl_spawn_capture_binary(
    const char *const argv[], void *buf, size_t cap, int timeout_ms,
    struct zcl_spawn_binary_observation *out);

/* The same exact capture and the same observation, except the child's
 * stderr is interleaved into the SAME pipe as stdout instead of being
 * discarded. A gate, a build, or any other child whose refusal is only
 * explained on stderr must be captured this way: with stderr dropped, a
 * caller that already paid for the whole run can report nothing but an
 * exit code, and the one line that names the cause is gone. Every other
 * guarantee — bounded payload, EOF, observed status, overflow and
 * deadline reporting — is identical to zcl_spawn_capture_binary(). */
struct zcl_result zcl_spawn_capture_binary_merged(
    const char *const argv[], void *buf, size_t cap, int timeout_ms,
    struct zcl_spawn_binary_observation *out);

/* The same bounded capture with the deadline outcome preserved separately
 * from the child's status. `timed_out` is always initialized when non-NULL
 * and is true only when this function killed the process group because the
 * supplied deadline elapsed. This is the form for callers whose protocol
 * distinguishes an incomplete timed-out action from a completed child that
 * happened to exit with 128 + SIGKILL. */
int zcl_spawn_capture_observed(const char *const argv[], char *buf, size_t cap,
                               int timeout_ms, bool *timed_out);

/* Diagnostic observation of one trusted child. Normal stdout prefix, exit,
 * and timeout behavior matches capture_observed; an I/O error returns -1
 * after containment cleanup. Tails are raw observed bytes, and complete is
 * true only after EOF without transport error. Observed totals saturate. */
#define ZCL_SPAWN_EVIDENCE_TAIL 512u
struct zcl_spawn_evidence {
    unsigned char stdout_tail[ZCL_SPAWN_EVIDENCE_TAIL];
    unsigned char stderr_tail[ZCL_SPAWN_EVIDENCE_TAIL];
    size_t stdout_len, stderr_len;
    uint64_t stdout_observed, stderr_observed;
    bool stdout_complete, stderr_complete;
    bool stdout_truncated, timed_out, exit_observed;
    int exit_code;
};
int zcl_spawn_capture_evidence(const char *const argv[], char *buf, size_t cap,
                               int timeout_ms, struct zcl_spawn_evidence *evidence);
#if defined(ZCL_TESTING) && !defined(_WIN32)
void zcl_spawn_evidence_test_hook(void (*hook)(int, int, void *), void *context);
void zcl_spawn_evidence_test_fail_io(bool enabled);
void zcl_spawn_evidence_test_prefork(void (*hook)(const int *, size_t, void *), void *context);
#endif

/* The same capture with the child started in `cwd`. A NULL `cwd` is exactly
 * zcl_spawn_capture_observed(). If the directory cannot be entered the child
 * never runs elsewhere: POSIX exits 126 before exec, and Windows passes `cwd`
 * as CreateProcessW's lpCurrentDirectory (the parent directory is unchanged)
 * and returns -1 when that launch fails. */
int zcl_spawn_capture_in_dir_observed(const char *const argv[], const char *cwd,
                                     char *buf, size_t cap, int timeout_ms,
                                     bool *timed_out);

/* The same as zcl_spawn_capture_in_dir_observed(), with stderr merged into
 * stdout as zcl_spawn_capture_merged_observed() does. A NULL `cwd` is exactly
 * zcl_spawn_capture_merged_observed(). Windows uses the same lpCurrentDirectory
 * launch and returns -1 when that directory cannot be entered. */
int zcl_spawn_capture_merged_in_dir_observed(const char *const argv[],
                                             const char *cwd, char *buf,
                                             size_t cap, int timeout_ms,
                                             bool *timed_out);

/* The same bounded, no-shell capture, except the child's stderr is
 * interleaved into the SAME pipe as stdout instead of being discarded to
 * /dev/null. Use this — not zcl_spawn_capture()/zcl_spawn_capture_observed()
 * — for any caller whose diagnostics matter on failure: a compiler writes
 * its errors to stderr, and `make`'s own "*** [target] Error N" lines go to
 * stderr too, so a stdout-only capture of a failing build silently returns
 * a log that stops at the last successful line with no indication anything
 * went wrong. `timed_out` has the same contract as
 * zcl_spawn_capture_observed(). */
int zcl_spawn_capture_merged_observed(const char *const argv[], char *buf,
                                      size_t cap, int timeout_ms,
                                      bool *timed_out);

/* The same bounded, no-shell capture with stdin/stdout/stderr attached to a
 * fresh controlling PTY. This is for installed local CLIs that explicitly
 * require terminal-backed stdio even in their single-turn mode. It inherits
 * the caller's environment and filesystem authority; unlike the separately
 * confined mesh_terminal_worker, it is NOT a sandbox and must never execute
 * fetched or otherwise untrusted programs. Output may contain terminal
 * control bytes and CRLF line endings. Timeout kills the whole child process
 * group and is preserved separately in `timed_out`. Windows refuses with -1. */
int zcl_spawn_pty_capture_observed(const char *const argv[], char *buf,
                                   size_t cap, int timeout_ms,
                                   bool *timed_out);

/* Cancellable capture for long fixed actions. The parent polls
 * `should_cancel` at most every 100 ms and, when it returns true, kills the
 * child's whole process group so compiler/test/fuzz descendants cannot
 * outlive the cancelled lease. `cancelled` is always initialized when
 * non-NULL. The callback runs only in the parent and may inspect durable
 * lifecycle state. All other semantics match zcl_spawn_capture(). */
typedef bool (*zcl_spawn_cancel_fn)(void *ctx);
/* Exact binary capture with merged stderr and process-group cancellation. */
struct zcl_result zcl_spawn_capture_binary_merged_cancelable(
    const char *const argv[], void *buf, size_t cap, int timeout_ms,
    zcl_spawn_cancel_fn should_cancel, void *cancel_ctx,
    struct zcl_spawn_binary_observation *out);

int zcl_spawn_capture_cancelable(
    const char *const argv[], char *buf, size_t cap, int timeout_ms,
    zcl_spawn_cancel_fn should_cancel, void *cancel_ctx, bool *cancelled);

/* Linux: execute the already-open ELF descriptor while retaining the same
 * capture, cancellation, and process-group cleanup contract. The caller owns
 * executable_fd through this call. Other platforms refuse with -1. */
int zcl_spawn_capture_cancelable_fd(
    int executable_fd, const char *const argv[], char *buf, size_t cap,
    int timeout_ms, zcl_spawn_cancel_fn should_cancel, void *cancel_ctx,
    bool *cancelled);

/* What this host's kernel accounted to one captured child. All fields come
 * from the kernel. On POSIX, `launched` is set once fork() succeeds and
 * usage comes from wait4() on that child: its own CPU plus every
 * descendant it reaped. On Linux the byte counters are read from
 * /proc/<pid>/io while the exited child is still an unreaped zombie
 * (waitid WNOWAIT), so they cover the same reaped descendants. `reaped`
 * false (ECHILD under SA_NOCLDWAIT, see the file header) leaves usage zero;
 * `io_observed` false means the kernel refused or lacks that file;
 * `io_error` then holds the errno of that refusal (0: not attempted). */
struct zcl_spawn_measure {
    bool launched;
    bool reaped;
    bool io_observed;
    int io_error;
    int pid;                     /* the launched child (and its group); 0 before launch */
    int64_t wall_us;             /* fork() to reap, host monotonic clock */
    int64_t cpu_user_us;
    int64_t cpu_system_us;
    int64_t max_rss_kib;         /* POSIX maximum resident set. */
    int64_t in_blocks;           /* ru_inblock: block-layer reads */
    int64_t out_blocks;          /* ru_oublock: block-layer writes */
    uint64_t read_bytes;         /* rchar: bytes through read-like calls */
    uint64_t write_bytes;        /* wchar: bytes through write-like calls */
    uint64_t storage_read_bytes; /* read_bytes: fetched from storage */
    uint64_t storage_write_bytes;/* write_bytes: sent toward storage */
    bool job_accounting_valid;  /* Windows: final whole-tree CPU and Job fields below. */
    uint64_t job_read_bytes, job_write_bytes, job_other_bytes;
    uint64_t job_peak_memory_bytes; /* Windows PeakJobMemoryUsed, in bytes. */
};

/* zcl_spawn_capture_cancelable() with host accounting. `measure` may be
 * NULL; when present it is always initialized. Windows records launch,
 * observed exit, PID and elapsed time. With job_accounting_valid set,
 * cpu_user_us and cpu_system_us cover the whole Job in microseconds,
 * including exited descendants. The Windows Job fields describe transfer
 * bytes and peak Job memory, independently of the POSIX usage fields. */
int zcl_spawn_capture_cancelable_measured(
    const char *const argv[], char *buf, size_t cap, int timeout_ms,
    zcl_spawn_cancel_fn should_cancel, void *cancel_ctx, bool *cancelled,
    struct zcl_spawn_measure *measure);

/* Called synchronously on each retained stdout fragment, before the next read.
 * Bytes are borrowed for this call only; do not retain them or block indefinitely.
 * Returning false refuses the stream, kills/reaps the owned child group and
 * sets refused. Overflow ends observed capture promptly and is independently
 * reported. No byte callback follows end notification or function return. */
typedef bool (*zcl_spawn_bytes_fn)(const void *bytes, size_t len, void *ctx);
/* Called once after observing child exit, pipe EOF, or transport failure. */
typedef void (*zcl_spawn_end_fn)(void *ctx);
struct zcl_result zcl_spawn_capture_binary_observe(
    const char *const argv[], void *buf, size_t cap, int timeout_ms,
    zcl_spawn_cancel_fn should_cancel, void *cancel_ctx, bool *cancelled,
    zcl_spawn_bytes_fn observe, zcl_spawn_end_fn on_end, void *observe_ctx, bool *refused,
    struct zcl_spawn_binary_observation *out, struct zcl_spawn_measure *measure);

/* Exact bytes with cancellation, EOF/overflow observation and child accounting. */
struct zcl_result zcl_spawn_capture_binary_cancelable_measured(
    const char *const argv[], void *buf, size_t cap, int timeout_ms,
    zcl_spawn_cancel_fn should_cancel, void *cancel_ctx, bool *cancelled,
    struct zcl_spawn_binary_observation *out, struct zcl_spawn_measure *measure);

/* zcl_spawn_capture_cancelable_measured() with the child's stderr merged
 * into the captured stream, as zcl_spawn_capture_merged_observed() does.
 * `measure->pid` is set at launch, before `should_cancel` first runs, so the
 * callback can observe the child's process group. Cancellation kills the
 * whole group (Job Object on Windows). */
int zcl_spawn_capture_merged_cancelable_measured(
    const char *const argv[], char *buf, size_t cap, int timeout_ms,
    zcl_spawn_cancel_fn should_cancel, void *cancel_ctx, bool *cancelled,
    struct zcl_spawn_measure *measure);

/* zcl_spawn_capture_cancelable_fd() with the same host accounting as
 * zcl_spawn_capture_cancelable_measured(). Linux only; other platforms
 * refuse with -1 and a zeroed `measure`. */
int zcl_spawn_capture_cancelable_fd_measured(
    int executable_fd, const char *const argv[], char *buf, size_t cap,
    int timeout_ms, zcl_spawn_cancel_fn should_cancel, void *cancel_ctx,
    bool *cancelled, struct zcl_spawn_measure *measure);

/* Programs launched by this file's primitives: one per successful fork()
 * that leads to the requested exec (the detached launcher's intermediate
 * child is not a second program). The process-wide count answers "did this
 * host launch anything"; the calling thread's count attributes launches to
 * work that runs on one thread without counting concurrent threads. Both
 * only ever increase. */
uint64_t zcl_spawn_launch_count(void);
uint64_t zcl_spawn_thread_launch_count(void);

/* Split `str` in place into whitespace-separated tokens (space/tab/CR/LF),
 * writing a pointer to each into argv[0..n-1] and argv[n] = NULL. `str` is
 * modified (strtok_r). At most `max`-1 tokens are stored (argv must hold
 * `max` entries including the NULL terminator). This is a plain whitespace
 * split for turning a trusted, simple command string into an execvp() argv —
 * NO shell: no quote, escape, or glob handling. A NULL/empty `str` yields 0.
 * Returns the number of tokens stored. */
size_t zcl_argv_split(char *str, const char *argv[], size_t max);

#endif /* ZCL_UTIL_SPAWN_H */

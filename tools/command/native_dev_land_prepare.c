/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: dev.land preparation of the landing worktree's make products --
 *          strict changed-TU compilation, the proof plan and the sealed
 *          proof's checker binaries -- right before proof admission.
 *
 * It rewrites no tracked file and makes no commit. (The regenerate-and-amend
 * phase that used to live beside it is gone: a generated or checked document
 * is a freshness gate the author fixes with its make target, and the queue
 * lands the tip exactly as submitted.)
 *
 * PROCESS RULE. `make` is the only program this file runs, always through
 * util/spawn.h's zcl_spawn_capture_merged_cancelable_measured() -- no popen(),
 * no system(), no shell command string.
 */

#include "command/native_dev_land_prepare.h"
#include "dev_proof.h"

#include "base/safe_alloc.h"
#include "platform/logical_cpu.h"
#include "platform/time_compat.h"
#include "util/spawn.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#if defined(__APPLE__)
#include <libproc.h> /* proc_listpgrppids, proc_pidinfo: group CPU progress */
#endif
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define DLP_MAKE_CAP (256u * 1024u)
#define DLP_TARGET_MAX 96u
/* Budgets for one prepare make: 10 minutes with no output and no CPU progress
 * in its process group, or 45 minutes of wall clock, whichever comes first. */
#define DLP_MAKE_IDLE_MS (10 * 60 * 1000)
#define DLP_MAKE_HARD_MS (45 * 60 * 1000)

static const char *dlp_find(const char *line, size_t len, const char *needle)
{
    size_t n = strlen(needle);
    if (!n || n > len) return NULL;
    for (size_t i = 0; i <= len - n; i++)
        if (line[i] == needle[0] && memcmp(line + i, needle, n) == 0)
            return line + i;
    return NULL;
}

static bool dlp_blank(char c)
{
    return c == ' ' || c == '\t' || c == '\r';
}

static bool dlp_token_at(const char *line, size_t len, size_t at,
                         const char *token)
{
    size_t n = strlen(token);
    return at <= len && n <= len - at && memcmp(line + at, token, n) == 0;
}

static bool dlp_digit(char c)
{
    return c >= '0' && c <= '9';
}

static size_t dlp_skip_digits(const char *line, size_t len, size_t at)
{
    while (at < len && dlp_digit(line[at])) at++;
    return at;
}

static size_t dlp_location_end(const char *line, size_t len, size_t colon)
{
    size_t at = dlp_skip_digits(line, len, colon + 1);
    if (at == colon + 1 || at >= len || line[at] != ':') return 0;
    at++;
    if (at < len && dlp_digit(line[at])) {
        at = dlp_skip_digits(line, len, at);
        if (at >= len || line[at] != ':') return 0;
        at++;
    }
    if (at >= len || line[at] != ' ') return 0;
    return at + 1;
}

static size_t dlp_diagnostic_start(const char *line, size_t len)
{
    static const char *const tools[] = {
        "ld.lld: ", "ld: ", "clang: ", "gcc: ", "cc: ",
    };
    size_t start = 0;
    while (start < len && dlp_blank(line[start])) start++;
    for (size_t i = 0; i < sizeof(tools) / sizeof(tools[0]); i++) {
        if (dlp_token_at(line, len, start, tools[i]))
            return start + strlen(tools[i]);
    }
    for (size_t i = start + 1; i < len; i++) {
        if (line[i] != ':') continue;
        size_t at = dlp_location_end(line, len, i);
        if (at) return at;
    }
    return start;
}

static const char *dlp_compiler_action(const char *line, size_t len)
{
    static const char *const severe[] = { "fatal error:", "error:" };
    static const char *const ignored[] = { "warning:", "note:" };
    size_t at = dlp_diagnostic_start(line, len);
    for (size_t i = 0; i < sizeof(severe) / sizeof(severe[0]); i++)
        if (dlp_token_at(line, len, at, severe[i])) return line + at;
    for (size_t i = 0; i < sizeof(ignored) / sizeof(ignored[0]); i++)
        if (dlp_token_at(line, len, at, ignored[i])) return NULL;
    const char *found = dlp_find(line, len, "undefined reference");
    const char *multiple = dlp_find(line, len, "multiple definition");
    if (multiple && (!found || multiple < found)) found = multiple;
    return found;
}

static const char *dlp_actionable_at(const char *line, size_t len, bool compiler)
{
    static const char *const generic[] = {
        "FAIL", "fail", "Error", "ERROR", "MISMATCH", "refused",
    };
    if (compiler) return dlp_compiler_action(line, len);
    const char *found = NULL;
    for (size_t i = 0; i < sizeof(generic) / sizeof(generic[0]); i++) {
        const char *at = dlp_find(line, len, generic[i]);
        if (at && (!found || at < found)) found = at;
    }
    return found;
}

static bool dlp_line_passed(const char *line, size_t len)
{
    size_t start = 0;
    while (start < len && dlp_blank(line[start])) start++;
    if (len - start >= 4 && memcmp(line + start, "PASS", 4) == 0 &&
        (len - start == 4 || dlp_blank(line[start + 4])))
        return true;
    const char *pass = dlp_find(line, len, ": PASS");
    if (!pass) return false;
    const char *action = dlp_actionable_at(line, len, true);
    return !action || pass < action;
}

static bool dlp_line_warning(const char *line, size_t len)
{
    size_t at = dlp_diagnostic_start(line, len);
    return dlp_token_at(line, len, at, "warning:");
}

static void dlp_copy_line(const char *line, size_t len, char *out, size_t cap)
{
    if (!out || !cap) return;
    if (len >= cap) len = cap - 1;
    if (len) memcpy(out, line, len);
    out[len] = '\0';
}

/* Compiler and linker diagnostics outrank gate summaries and Make's tail. */
static void dlp_first_actionable(const char *text, char *out, size_t cap)
{
    if (out && cap) out[0] = '\0';
    if (!text || !out || !cap) return;
    for (int compiler = 1; compiler >= 0; compiler--) {
        const char *line = text;
        while (*line) {
            const char *newline = strchr(line, '\n');
            size_t len = newline ? (size_t)(newline - line) : strlen(line);
            if (len && line[len - 1] == '\r') len--;
            if (dlp_actionable_at(line, len, compiler == 1) &&
                !dlp_line_passed(line, len) && !dlp_line_warning(line, len)) {
                dlp_copy_line(line, len, out, cap);
                return;
            }
            if (!newline) break;
            line = newline + 1;
        }
    }
}

/* The sink is synchronous; captured bytes remain owned by this adapter. */
static void dlp_report(zcl_land_prepare_sink sink, void *context,
    const char *target, int rc, bool timed_out, int64_t elapsed_ms,
    const char *bytes)
{
    if (!sink) return;
    if (!bytes) bytes = "";
    size_t length = strlen(bytes);
    char header[384];
    int wrote = snprintf(header, sizeof(header),
        "\nzcl.dev_land.prepare.v1 target=%s rc=%d timed_out=%d elapsed_ms=%lld captured_bytes=%zu possibly_truncated=%d\n--- preparation output begin ---\n",
        target, rc, timed_out ? 1 : 0, (long long)elapsed_ms, length,
        length == DLP_MAKE_CAP - 1 ? 1 : 0);
    if (wrote > 0 && (size_t)wrote < sizeof(header)) sink(context, header);
    else sink(context, "\nzcl.dev_land.prepare.v1 metadata_unavailable=1\n");
    sink(context, bytes);
    sink(context, "\n--- preparation output end ---\n");
}

/* Success is one line: the measured elapsed time is how the budgets above
 * get set from evidence instead of from a failure. */
static void dlp_report_ok(zcl_land_prepare_sink sink, void *context,
    const char *target, int64_t elapsed_ms, size_t captured)
{
    if (!sink) return;
    char line[384];
    int wrote = snprintf(line, sizeof(line),
        "zcl.dev_land.prepare.v1 target=%s rc=0 timed_out=0 elapsed_ms=%lld captured_bytes=%zu\n",
        target, (long long)elapsed_ms, captured);
    if (wrote > 0 && (size_t)wrote < sizeof(line)) sink(context, line);
}

[[maybe_unused]] static unsigned long long dlp_ticks_sum(unsigned long long a,
                                        unsigned long long b)
{
    return ULLONG_MAX - a < b ? ULLONG_MAX : a + b;
}

#if defined(__linux__)
static void dlp_linux_member_ticks(const char *name, int pgrp,
                                   unsigned long long *sum)
{
    char path[64], text[1024];
    if (name[0] < '1' || name[0] > '9') return;
    int wrote = snprintf(path, sizeof(path), "/proc/%s/stat", name);
    if (wrote < 0 || (size_t)wrote >= sizeof(path)) return;
    FILE *f = fopen(path, "r");
    if (!f) return;
    const char *close_paren = fgets(text, sizeof(text), f) ?
        strrchr(text, ')') : NULL;
    (void)fclose(f);
    if (!close_paren) return;
    unsigned long long ut, st, cut, cst;
    int group;
    if (sscanf(close_paren + 1,
               " %*c %*d %d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu %llu %llu",
               &group, &ut, &st, &cut, &cst) == 5 && group == pgrp) {
        *sum = dlp_ticks_sum(*sum, ut);
        *sum = dlp_ticks_sum(*sum, st);
        *sum = dlp_ticks_sum(*sum, cut);
        *sum = dlp_ticks_sum(*sum, cst);
    }
}
#endif

/* Cumulative CPU ticks (user+system, own and reaped children) of every live
 * process in process group `pgrp`. It moves whenever a compiler, linker or
 * test binary of the build is running or has just finished; a wedged group
 * holds it still. Linux reads /proc and macOS reads libproc; elsewhere it is
 * unavailable, so progress there is output alone. */
static bool dlp_group_ticks(int pgrp, unsigned long long *observed)
{
    unsigned long long sum = 0;
#ifdef __linux__
    DIR *dir = opendir("/proc");
    struct dirent *entry;
    if (!dir) return false;
    for (;;) {
        errno = 0;
        entry = readdir(dir);
        if (!entry) break;
        dlp_linux_member_ticks(entry->d_name, pgrp, &sum);
    }
    int err = errno;
    int close_status = closedir(dir);
    if (err != 0 || close_status != 0) return false;
#elif defined(__APPLE__)
    /* Live members of the group, each one's cumulative user+system CPU time.
     * A reaped child's time leaves the sum, which is also a change, so a
     * build that is compiling moves this and a wedged group holds it still. */
    pid_t members[512];
    int bytes = proc_listpgrppids((pid_t)pgrp, members, (int)sizeof(members));
    if (bytes <= 0) return false;
    int count = bytes / (int)sizeof(members[0]);
    for (int i = 0; i < count; i++) {
        struct proc_taskinfo task;
        if (members[i] <= 0) continue;
        if (proc_pidinfo(members[i], PROC_PIDTASKINFO, 0, &task,
                         (int)sizeof(task)) != (int)sizeof(task)) continue;
        sum = dlp_ticks_sum(sum, task.pti_total_user);
        sum = dlp_ticks_sum(sum, task.pti_total_system);
    }
#else
    (void)pgrp;
    return false;
#endif
    *observed = sum;
    return true;
}

static int64_t dlp_elapsed_ms(int64_t now, int64_t before)
{
    if (now <= before) return 0;
    if (before < 0 && now > INT64_MAX + before) return INT64_MAX;
    return now - before;
}

/* Progress-aware budget. `make -s` is silent while it compiles, so a bare
 * output clock cannot tell a slow build from a wedged one; the group's CPU
 * can. The run is cancelled (its whole process group killed) when neither
 * output nor group CPU has moved for `idle_ms`, or when `hard_ms` of wall
 * clock has passed whatever it is doing. */
struct dlp_watch {
    const char *buf;                  /* zero-filled capture, grows in place */
    const struct zcl_spawn_measure *measure;
    size_t seen;
    unsigned long long ticks;
    int64_t started_ms, progress_ms, probed_ms;
    int idle_ms, hard_ms;
    bool idle_hit, hard_hit;
};

#define DLP_PROBE_MS 250

static bool dlp_watch_cancel(void *ctx)
{
    struct dlp_watch *w = (struct dlp_watch *)ctx;
    int64_t now = platform_time_monotonic_ms();
    size_t used = w->seen;
    if (used < DLP_MAKE_CAP) used += strlen(w->buf + used);
    if (used != w->seen) {
        w->seen = used;
        w->progress_ms = now;
    }
    if (w->measure->pid > 0 &&
        dlp_elapsed_ms(now, w->probed_ms) >= DLP_PROBE_MS) {
        unsigned long long ticks;
        w->probed_ms = now;
        if (dlp_group_ticks(w->measure->pid, &ticks) && ticks != w->ticks) {
            w->ticks = ticks;
            w->progress_ms = now;
        }
    }
    if (dlp_elapsed_ms(now, w->started_ms) >= (int64_t)w->hard_ms)
        w->hard_hit = true;
    else if (dlp_elapsed_ms(now, w->progress_ms) >= (int64_t)w->idle_ms)
        w->idle_hit = true;
    return w->hard_hit || w->idle_hit;
}

static int dlp_make_refuse(zcl_land_prepare_sink sink, void *context,
    const char *target, char *why, size_t why_cap, const char *reason)
{
    if (why && why_cap) (void)snprintf(why, why_cap, "%s", reason);
    dlp_report(sink, context, target, -1, false, 0, reason);
    return -1;
}

static const char *dlp_failure_suffix(bool timed_out, bool hard, bool truncated)
{
    if (timed_out)
        return hard ? " (timed out: hard ceiling)" :
                      " (timed out: idle, no output or CPU progress)";
    return truncated ?
        " (captured output truncated; no actionable diagnostic retained)" : "";
}

/* Run the native target under the idle and hard budgets. */
static int dlp_make_run(const char *const argv[], const char *target,
    int idle_ms, int hard_ms, bool allocation_failure,
    zcl_land_prepare_sink sink, void *context, char *why, size_t why_cap)
{
    char *buf = allocation_failure ? NULL :
        (char *)zcl_malloc(DLP_MAKE_CAP, "dev.land.prepare.make");
    if (!buf) {
        char reason[160];
        (void)snprintf(reason, sizeof(reason), "out of memory running make %s", target);
        return dlp_make_refuse(sink, context, target, why, why_cap, reason);
    }
    memset(buf, 0, DLP_MAKE_CAP);
    struct zcl_spawn_measure measure;
    struct dlp_watch watch = { .buf = buf, .measure = &measure,
        .idle_ms = idle_ms, .hard_ms = hard_ms };
    bool cancelled = false;
    int64_t started = platform_time_monotonic_ms();
    watch.started_ms = watch.progress_ms = watch.probed_ms = started;
    memset(&measure, 0, sizeof(measure));
    int rc = zcl_spawn_capture_merged_cancelable_measured(
        argv, buf, DLP_MAKE_CAP, 0, dlp_watch_cancel, &watch, &cancelled,
        &measure);
    int64_t elapsed = dlp_elapsed_ms(platform_time_monotonic_ms(), started);
    size_t captured = strlen(buf);
    if (rc == 0 && !measure.reaped) {
        rc = -1;
        (void)snprintf(why, why_cap, "make %s exit status unavailable", target);
    }
    bool timed_out = cancelled && rc != 0;
    if (rc == 0) {
        dlp_report_ok(sink, context, target, elapsed, captured);
    } else {
        dlp_report(sink, context, target, rc, timed_out, elapsed, buf);
        if (!why[0]) dlp_first_actionable(buf, why, why_cap);
        if (!why[0])
            (void)snprintf(why, why_cap, "make %s failed%s", target,
                dlp_failure_suffix(timed_out, watch.hard_hit,
                                   captured == DLP_MAKE_CAP - 1));
    }
    free(buf);
    return rc;
}

static bool dlp_target_valid(const char *target)
{
    if (target[0] == '-') return false;
    for (const char *p = target; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '=' || isspace(c) || iscntrl(c)) return false;
    }
    return true;
}

static int dlp_make(const char *wt, const char *target, int idle_ms,
    int hard_ms, bool allocation_failure, zcl_land_prepare_sink sink,
    void *context, char *why, size_t why_cap)
{
    if (!why || !why_cap)
        return dlp_make_refuse(sink, context, "(invalid)", why, why_cap,
                               "invalid diagnostic buffer");
    why[0] = '\0';
    if (!wt || !wt[0] || !target || !target[0])
        return dlp_make_refuse(sink, context, "(invalid)", why, why_cap,
                               "invalid make worktree or target");
    if (!dlp_target_valid(target))
        return dlp_make_refuse(sink, context, "(invalid)", why, why_cap,
            "invalid make target: options, assignments, control/whitespace refused");
    if (idle_ms <= 0 || hard_ms <= 0)
        return dlp_make_refuse(sink, context, target, why, why_cap,
                               "invalid make budget: milliseconds must be positive");
    if (strlen(target) > DLP_TARGET_MAX)
        return dlp_make_refuse(sink, context, "(invalid)", why, why_cap,
                               "make target too long (96-byte maximum)");
    char jobs[16];
    if (!platform_build_jobs_arg(jobs))
        return dlp_make_refuse(sink, context, target, why, why_cap,
            "landing build job count unavailable (ZCL_BUILD_MAX_JOBS must be a positive uint32 decimal)");
    const char *argv[] = { "make", jobs, "-s", "-C", wt, target, NULL };
    return dlp_make_run(argv, target, idle_ms, hard_ms, allocation_failure,
                        sink, context, why, why_cap);
}

#ifdef ZCL_TESTING
int zcl_dev_land_prepare_make_for_test(const char *wt, const char *target,
    int idle_ms, int hard_ms, bool allocation_failure,
    zcl_land_prepare_sink sink, void *context, char *why, size_t why_cap)
{
    return dlp_make(wt, target, idle_ms, hard_ms, allocation_failure, sink,
                    context, why, why_cap);
}
#endif

bool zcl_dev_land_restart_plan_prepare_observed(const char *wt, char *why,
                                       size_t why_cap, zcl_land_prepare_sink sink, void *context,
                                       zcl_land_prepare_begin begin)
{
    char path[4096 + 32];
    struct stat st;
    if (!wt || !wt[0] || !why || why_cap == 0) return false;
    why[0] = '\0';
    int wrote = snprintf(path, sizeof(path), "%s/" ZCL_DEV_PROOF_PLAN_REL, wt);
    if (wrote < 0 || (size_t)wrote >= sizeof(path)) {
        (void)snprintf(why, why_cap, "landing proof plan path too long");
        return false;
    }
    /* Reuse the proof's strict changed-TU compile and changed-capability gate
     * before creating metadata or admitting a bundle proof. */
    if (begin && !begin(context, "proof-compile-changed")) {
        (void)snprintf(why, why_cap, "preparation progress persistence refused");
        return false;
    }
    if (dlp_make(wt, "proof-compile-changed", DLP_MAKE_IDLE_MS,
                 DLP_MAKE_HARD_MS, false, sink, context, why, why_cap) != 0)
        return false;
    /* Lint or dependency preparation may rewrite source metadata before this
     * runs. Mere existence says nothing about the
     * plan's BASE_GENERATION. The native target's FORCE prerequisite seals
     * this checkout after every preparation stage has finished. */
    if (begin && !begin(context, ZCL_DEV_PROOF_PLAN_REL)) {
        (void)snprintf(why, why_cap, "preparation progress persistence refused");
        return false;
    }
    if (dlp_make(wt, ZCL_DEV_PROOF_PLAN_REL, DLP_MAKE_IDLE_MS,
                 DLP_MAKE_HARD_MS, false, sink, context, why, why_cap) != 0)
        return false;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)snprintf(why, why_cap, "landing proof plan not produced by make");
        return false;
    }
    return true;
}

#if defined(__linux__)
static bool dlp_fixture_missing(const char *root, const char *target,
                                bool *missing, char *why, size_t cap)
{
    char path[4096 + 96];
    struct stat st;
    int wrote = snprintf(path, sizeof(path), "%s/%s", root, target);
    if (wrote < 0 || (size_t)wrote >= sizeof(path)) {
        (void)snprintf(why, cap, "fixture path too long: %s", target);
        return false;
    }
    if (lstat(path, &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            (void)snprintf(why, cap, "fixture is not a regular file: %s", target);
            return false;
        }
        *missing = false;
        return true;
    }
    if (errno != ENOENT) {
        (void)snprintf(why, cap, "fixture inspection failed: %s", target);
        return false;
    }
    *missing = true;
    return true;
}

bool zcl_dev_land_fixtures_prepare_observed(const char *wt, const char *donor,
    char *why, size_t cap, zcl_land_prepare_sink sink, void *context,
    zcl_land_prepare_begin begin)
{
    static const char *const targets[] = {
        "build/hotswap/zcl_rollback_fixture_a.so",
        "build/hotswap/zcl_rollback_fixture_b.so",
    };
    if (!wt || !wt[0] || !why || !cap) return false;
    why[0] = 0;
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
        bool missing;
        if (!dlp_fixture_missing(wt, targets[i], &missing, why, cap)) return false;
        if (!missing) continue;
        if (!donor) {
            (void)snprintf(why, cap, "fixture donor worktree unavailable");
            return false;
        }
        /* A donor may have been rebuilt for a different branch after submit.
         * Produce a missing fixture from this candidate's own Makefile. */
        if (begin && !begin(context, targets[i])) {
            (void)snprintf(why, cap, "preparation progress persistence refused");
            return false;
        }
        if (dlp_make(wt, targets[i], DLP_MAKE_IDLE_MS, DLP_MAKE_HARD_MS,
                     false, sink, context, why, cap) != 0) return false;
        if (!dlp_fixture_missing(wt, targets[i], &missing, why, cap)) return false;
        if (missing) {
            (void)snprintf(why, cap, "fixture not produced: %s", targets[i]);
            return false;
        }
    }
    return true;
}
#endif

/* The sealed proof copies its generated-docs checker binaries out of this
 * worktree before any dimension builds inside the generation and refuses
 * the proof when one is absent. A cold worktree — a fresh landing lane or
 * a new scratch clone — has none of them until something runs their
 * target; docs-proof-tools is the Makefile's own list of this exact set.
 * Build only when a member is missing, so a warm worktree pays nothing. */
static const char *const DLP_PROOF_TOOLS[] = {
    "build/bin/z23-lint",
    "build/bin/z23-fleet-observe",
    "build/bin/gen_capability_inventory",
};

static bool dlp_proof_tool_present(const char *wt, const char *tool,
                                    char *why, size_t why_cap)
{
    char path[4096 + 64];
    struct stat st;
    int wrote = snprintf(path, sizeof(path), "%s/%s", wt, tool);
    if (wrote < 0 || (size_t)wrote >= sizeof(path)) {
        (void)snprintf(why, why_cap, "proof tool path too long: %s", tool);
        return false;
    }
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

bool zcl_dev_land_proof_tools_prepare_observed(const char *wt, char *why,
                                      size_t why_cap, zcl_land_prepare_sink sink, void *context,
                                      zcl_land_prepare_begin begin)
{
    size_t missing = 0, i;
    if (!wt || !wt[0] || !why || why_cap == 0) return false;
    why[0] = '\0';
    for (i = 0; i < sizeof(DLP_PROOF_TOOLS) / sizeof(DLP_PROOF_TOOLS[0]);
         i++) {
        if (!dlp_proof_tool_present(wt, DLP_PROOF_TOOLS[i], why, why_cap)) {
            if (why[0])
                return false; /* path overflow, not a missing file */
            missing = 1;
            break;
        }
    }
    if (!missing)
        return true;
    if (begin && !begin(context, "docs-proof-tools")) {
        (void)snprintf(why, why_cap, "preparation progress persistence refused");
        return false;
    }
    if (dlp_make(wt, "docs-proof-tools", DLP_MAKE_IDLE_MS, DLP_MAKE_HARD_MS, false, sink, context, why, why_cap) != 0)
        return false;
    for (i = 0; i < sizeof(DLP_PROOF_TOOLS) / sizeof(DLP_PROOF_TOOLS[0]);
         i++) {
        if (!dlp_proof_tool_present(wt, DLP_PROOF_TOOLS[i], why, why_cap)) {
            if (!why[0])
                (void)snprintf(why, why_cap,
                               "proof_generation_dependency_unavailable:%s "
                               "(make docs-proof-tools)",
                               DLP_PROOF_TOOLS[i]);
            return false;
        }
    }
    return true;
}

bool zcl_dev_land_restart_plan_prepare(const char *wt, char *why, size_t cap)
{
    return zcl_dev_land_restart_plan_prepare_observed(wt, why, cap, NULL, NULL, NULL);
}

bool zcl_dev_land_proof_tools_prepare(const char *wt, char *why, size_t cap)
{
    return zcl_dev_land_proof_tools_prepare_observed(wt, why, cap, NULL, NULL, NULL);
}

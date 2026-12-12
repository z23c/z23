/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Budget each proof step from this checkout's own measurements and
 * kill only a step that has genuinely stopped.
 *
 * The wall this replaces was a single constant applied to every step. Under
 * load the test dimension took 19 minutes against a 15-minute cap, the proof
 * reported `child_proof_failed_exit_124`, and the tests it had just killed
 * would have gone green four minutes later. A flat cap is wrong in both
 * directions: it murders healthy slow work, and it lets a genuinely hung step
 * hold the queue for the whole cap.
 *
 * So a step is planned, not timed out. Its budget comes from what it is about
 * to do — for the test dimension, the groups the impact plan selected, each
 * carrying the wall time this checkout last measured for it. While it runs,
 * the thing watched is its LOG, not the clock: a step that is still writing is
 * alive. It is killed only when it has been silent for longer than the
 * no-progress window AND its budget is already spent, or when it crosses the
 * hard ceiling no matter how loud it is. */

#define _GNU_SOURCE
#include "dev_proof_budget.h"
#include "dev_proof_rootless_confinement.h"
#include "devloop.h"

#include "base/safe_alloc.h"
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "platform/os_proc.h"
#include "platform/process_compat.h"
#include "platform/time_compat.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define TIMING_ROWS_MAX 1024u
#define TIMING_LINE_MAX 512u

struct timing_row {
    char key[PROOF_TIMING_KEY_MAX];
    int64_t samples[PROOF_HISTORY_MAX];
    size_t count;
};

struct timing_table {
    struct timing_row rows[TIMING_ROWS_MAX];
    size_t count;
};

const char *zcl_dev_proof_kill_cause_name(enum zcl_dev_proof_kill_cause cause)
{
    switch (cause) {
    case ZCL_DEV_PROOF_KILL_NONE: return "none";
    case ZCL_DEV_PROOF_KILL_NO_PROGRESS: return "no_progress";
    case ZCL_DEV_PROOF_KILL_HARD_CEILING: return "hard_ceiling";
    case ZCL_DEV_PROOF_KILL_CANCELLED: return "cancelled";
    }
    return "unknown";
}

static bool proof_decimal(const char *text, char **end, int64_t *out)
{
    if (*text < '0' || *text > '9') return false;
    errno = 0;
    long long value = strtoll(text, end, 10);
    if (errno || *end == text || value < 0 || value > INT64_MAX)
        return false;
    *out = (int64_t)value;
    return true;
}

int64_t zcl_dev_proof_ceiling_ms(void)
{
    const char *text = getenv("ZCL_PROOF_TIMEOUT_MS");
    if (!text || !*text) return PROOF_TIMEOUT_MS;
    char *end = NULL;
    int64_t value;
    if (!proof_decimal(text, &end, &value) || *end || value == 0)
        return PROOF_TIMEOUT_MS;
    /* Raise only. A machine may say a step deserves longer than an hour; no
     * machine gets to make the ceiling shorter than the shipped one. */
    if (value < PROOF_TIMEOUT_MS) return PROOF_TIMEOUT_MS;
    if (value > PROOF_TIMEOUT_MAX_MS) return PROOF_TIMEOUT_MAX_MS;
    return (int64_t)value;
}

struct zcl_dev_proof_budget zcl_dev_proof_budget_make(int64_t planned_ms,
                                                      int64_t floor_ms)
{
    struct zcl_dev_proof_budget budget;
    budget.ceiling_ms = zcl_dev_proof_ceiling_ms();
    budget.no_progress_ms = PROOF_NO_PROGRESS_MS;
    if (floor_ms < 0) floor_ms = 0;
    budget.budget_ms = planned_ms < floor_ms ? floor_ms : planned_ms;
    if (budget.budget_ms > budget.ceiling_ms)
        budget.budget_ms = budget.ceiling_ms;
    return budget;
}

static bool budget_valid(const struct zcl_dev_proof_budget *b)
{
    if (!b || b->budget_ms < 0 || b->no_progress_ms < 0 ||
        b->ceiling_ms < 0 || b->ceiling_ms > PROOF_TIMEOUT_MAX_MS) return false;
    /* Serial docs capture uses an exact timeout with both windows zero. */
    return b->ceiling_ms || (!b->no_progress_ms && b->budget_ms > 0 &&
                             b->budget_ms <= PROOF_TIMEOUT_MAX_MS);
}

enum zcl_dev_proof_kill_cause zcl_dev_proof_budget_verdict(
    const struct zcl_dev_proof_budget *budget, int64_t elapsed_ms,
    int64_t last_progress_age_ms)
{
    if (!budget_valid(budget) || elapsed_ms < 0 || last_progress_age_ms < 0)
        return ZCL_DEV_PROOF_KILL_HARD_CEILING;
    if (budget->ceiling_ms > 0 && elapsed_ms >= budget->ceiling_ms)
        return ZCL_DEV_PROOF_KILL_HARD_CEILING;
    if (elapsed_ms >= budget->budget_ms &&
        last_progress_age_ms >= budget->no_progress_ms)
        return ZCL_DEV_PROOF_KILL_NO_PROGRESS;
    return ZCL_DEV_PROOF_KILL_NONE;
}

/* ── The rolling table ─────────────────────────────────────────────────── */

/* Keep the directory and writer lock across the entire read-modify-replace.
 * A reader needs only the retained directory and a snapshot of table.tsv. */
struct timing_state {
    struct platform_directory_transaction dir;
    struct platform_directory_lock lock;
    struct timing_table table;
};

#if defined(__APPLE__)
/* Traverse the fixed Darwin aliases from their canonical root, keeping
 * O_NOFOLLOW on /private and on every component below it. */
static bool timing_darwin_alias(const char *state)
{
    if (strncmp(state, "/tmp", 4) != 0 &&
        strncmp(state, "/var", 4) != 0 &&
        strncmp(state, "/etc", 4) != 0) return false;
    return state[4] == '\0' || state[4] == '/';
}
#endif

static bool timing_directory(const char *state, bool create,
                             struct platform_directory_transaction *dir)
{
    char path[PATH_MAX];
    if (!state || !*state || strlen(state) >= sizeof(path)) return false;
#if defined(_WIN32)
    return _fullpath(path, state, sizeof(path)) &&
           platform_directory_transaction_bootstrap_child(path, "timing", create, dir)
               == PLATFORM_DIRECTORY_OK;
#else
    const char *prefix = "";
#if defined(__APPLE__)
    if (timing_darwin_alias(state)) prefix = "/private";
#endif
    int n = snprintf(path, sizeof(path), "%s%s", prefix, state);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = open(*path == '/' ? "/" : ".", flags);
    char *next = NULL;
    for (char *part = strtok_r(path, "/", &next); fd >= 0 && part;
         part = strtok_r(NULL, "/", &next)) {
        int child = strcmp(part, "..") == 0 ? -1 : openat(fd, part, flags);
        close(fd);
        fd = child;
    }
    if (fd < 0) return false;
    struct platform_directory_transaction parent = {.native = (uintptr_t)fd};
    bool ok = platform_directory_transaction_open_child(&parent, "timing", create, dir)
              == PLATFORM_DIRECTORY_OK;
    platform_directory_transaction_close(&parent);
    return ok;
#endif
}

static bool timing_samples(const char *scan, struct timing_row *row)
{
    for (;;) {
        char *end = NULL;
        int64_t value;
        if (row->count == PROOF_HISTORY_MAX ||
            !proof_decimal(scan, &end, &value)) return false;
        row->samples[row->count++] = value;
        if (*end == '\0' || strcmp(end, "\n") == 0) return true;
        if (*end != ' ') return false;
        scan = end + 1;
    }
}

static bool timing_parse_row(char *line, struct timing_row *row)
{
    char *tab = strchr(line, '\t');
    if (!tab) return false;
    *tab = '\0';
    size_t key_len = strlen(line);
    if (key_len == 0 || key_len >= PROOF_TIMING_KEY_MAX) return false;
    memset(row, 0, sizeof(*row));
    memcpy(row->key, line, key_len + 1);
    return timing_samples(tab + 1, row);
}

static struct timing_row *timing_find(struct timing_table *table,
                                      const char *key)
{
    for (size_t i = 0; i < table->count; i++)
        if (strcmp(table->rows[i].key, key) == 0) return &table->rows[i];
    return NULL;
}

static bool timing_key_ok(const char *key)
{
    if (!key || !*key || strlen(key) >= PROOF_TIMING_KEY_MAX) return false;
    for (const char *p = key; *p; p++)
        if ((unsigned char)*p <= ' ' || *p == 127) return false;
    return true;
}

/* Old tables used the process umask. Accept owner-written regular files
 * inside the private directory, including the original 0644 tables. */
static enum platform_directory_result timing_open_table(
    struct platform_directory_transaction *dir, struct platform_directory_child *file)
{
#if defined(_WIN32)
    return platform_directory_child_open_result(dir, "table.tsv", false, false, file, NULL);
#else
    int fd = openat((int)dir->native, "table.tsv", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? PLATFORM_DIRECTORY_MISSING : PLATFORM_DIRECTORY_IO;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_nlink != 1 || (st.st_mode & 022)) {
        close(fd);
        return PLATFORM_DIRECTORY_REFUSED;
    }
    file->native = (uintptr_t)fd;
    return PLATFORM_DIRECTORY_OK;
#endif
}

static bool timing_decode(char *data, size_t size, struct timing_table *table)
{
    if (size == 0) goto corrupt;
    for (char *p = data, *end = data + size; p < end;) {
        char *lf = memchr(p, '\n', (size_t)(end - p));
        if (!lf || table->count == TIMING_ROWS_MAX) goto corrupt;
        *lf = 0;
        struct timing_row *row = &table->rows[table->count];
        if (lf - p >= TIMING_LINE_MAX || memchr(p, 0, (size_t)(lf - p)) ||
            !timing_parse_row(p, row) || !timing_key_ok(row->key) ||
            timing_find(table, row->key))
            goto corrupt;
        table->count++;
        p = lf + 1;
    }
    return true;

corrupt:
    memset(table, 0, sizeof(*table));
    return false;
}

static bool timing_load(struct timing_state *state)
{
    struct platform_directory_child file;
    platform_directory_child_init(&file);
    enum platform_directory_result rc = timing_open_table(&state->dir, &file);
    if (rc != PLATFORM_DIRECTORY_OK) return rc == PLATFORM_DIRECTORY_MISSING;
    struct platform_directory_child_info info;
    char *data = NULL;
    bool ok = platform_directory_child_info(&file, &info) &&
              info.size > 0 && info.size <= TIMING_ROWS_MAX * TIMING_LINE_MAX &&
              (data = zcl_calloc(1, (size_t)info.size, "proof_history")) &&
              platform_directory_child_read_exact(&file, data, (size_t)info.size, 0) &&
              timing_decode(data, (size_t)info.size, &state->table);
    platform_directory_child_close(&file);
    free(data);
    return ok;
}

static void timing_close(struct timing_state *state)
{
    if (!state) return;
    platform_directory_lock_release(&state->lock);
    platform_directory_transaction_close(&state->dir);
    free(state);
}

static struct timing_state *timing_begin(const char *root, bool write)
{
    struct timing_state *state = zcl_calloc(1, sizeof(*state), "dev_proof_timing_table");
    if (!state) return NULL;
    platform_directory_transaction_init(&state->dir);
    platform_directory_lock_init(&state->lock);
    if (!timing_directory(root, write, &state->dir) ||
        (write && platform_directory_lock_acquire(&state->dir, "table.lock", true,
            PLATFORM_DIRECTORY_LOCK_EXCLUSIVE, &state->lock) != PLATFORM_DIRECTORY_OK) ||
        !timing_load(state)) {
        timing_close(state);
        return NULL;
    }
    return state;
}

static bool timing_write_row(struct platform_directory_child *file,
                             const struct timing_row *row, uint64_t *offset)
{
    char line[TIMING_LINE_MAX];
    size_t used = strlen(row->key);
    memcpy(line, row->key, used);
    for (size_t s = 0; s < row->count; s++) {
        int n = snprintf(line + used, sizeof(line) - used, "%c%lld",
                         s ? ' ' : '\t', (long long)row->samples[s]);
        if (n < 0 || (size_t)n >= sizeof(line) - used) return false;
        used += (size_t)n;
    }
    line[used++] = '\n';
    if (!platform_directory_child_write_exact(file, line, used, *offset)) return false;
    *offset += used;
    return true;
}

static bool timing_store(struct timing_state *state)
{
    struct platform_directory_child file;
    platform_directory_child_init(&file);
    if (!platform_directory_child_create(&state->dir, "table.tsv.tmp", &file)) return false;
    uint64_t offset = 0;
    bool ok = true;
    for (size_t i = 0; i < state->table.count && ok; i++)
        ok = timing_write_row(&file, &state->table.rows[i], &offset);
    ok = ok && platform_directory_child_flush(&file) &&
         platform_directory_child_replace(&state->dir, &file, "table.tsv", false);
    platform_directory_child_close(&file);
    return ok;
}

static void timing_row_append(struct timing_row *row, int64_t observed_ms)
{
    if (row->count == PROOF_HISTORY_MAX) {
        memmove(row->samples, row->samples + 1,
                sizeof(row->samples[0]) * (PROOF_HISTORY_MAX - 1));
        row->count = PROOF_HISTORY_MAX - 1;
    }
    row->samples[row->count++] = observed_ms;
}

static bool timing_add(struct timing_table *table, const char *key, int64_t observed_ms)
{
    if (!timing_key_ok(key) || observed_ms < 0) return false;
    struct timing_row *row = timing_find(table, key);
    if (!row) {
        if (table->count == TIMING_ROWS_MAX) return false;
        row = &table->rows[table->count++];
        memset(row, 0, sizeof(*row));
        (void)snprintf(row->key, sizeof(row->key), "%s", key);
    }
    timing_row_append(row, observed_ms);
    return true;
}

bool zcl_dev_proof_timing_note(const char *state_dir, const char *key,
                               int64_t observed_ms)
{
    if (!timing_key_ok(key) || observed_ms < 0) return false;
    struct timing_state *state = timing_begin(state_dir, true);
    if (!state) return false;
    bool ok = timing_add(&state->table, key, observed_ms) && timing_store(state);
    timing_close(state);
    return ok;
}

/* What history argues a key deserves: twice its worst recent run plus a
 * minute of headroom. A group this checkout measures in seconds ends up with
 * far less than the compiled default; a genuinely slow group ends up with far
 * more. */
static int64_t allowance_from_samples(const struct timing_row *row)
{
    int64_t worst = 0;
    for (size_t i = 0; i < row->count; i++)
        if (row->samples[i] > worst) worst = row->samples[i];
    if (worst > (INT64_MAX - 60000) / 2) return INT64_MAX;
    return worst * 2 + 60000;
}

int64_t zcl_dev_proof_timing_allowance_ms(const char *state_dir,
                                          const char *key, int64_t fallback_ms)
{
    if (!timing_key_ok(key)) return fallback_ms;
    struct timing_state *state = timing_begin(state_dir, false);
    if (!state) return fallback_ms;
    const struct timing_row *row = timing_find(&state->table, key);
    int64_t allowance = !row || row->count == 0 ? fallback_ms
                                                : allowance_from_samples(row);
    timing_close(state);
    return allowance;
}

/* ── Reading the harness's own banners ─────────────────────────────────── */

static bool group_line_args_present(const char *line, const char *group,
                                    size_t group_size, const int64_t *ms)
{
    return line && group && group_size && ms;
}

/* The seconds are the last comma-separated field before the paren; a
 * skip note can sit between the status and the time. */
static const char *group_line_seconds_field(const char *status,
                                            const char *close)
{
    const char *seconds = NULL;
    for (const char *p = status; p < close; p++)
        if (*p == ',') seconds = p + 1;
    if (!seconds) return NULL;
    while (seconds < close && *seconds == ' ') seconds++;
    return seconds;
}

/* Decimal seconds are bounded before multiplication; accept at most three
 * fractional digits so conversion to milliseconds is exact. */
static bool group_line_whole(const char **cursor, const char *close,
                             int64_t *whole)
{
    const char *p = *cursor;
    if (p >= close || *p < '0' || *p > '9') return false;
    int64_t value = 0;
    const int64_t limit = INT64_MAX / 1000;
    while (p < close && *p >= '0' && *p <= '9') {
        int digit = *p++ - '0';
        if (value > (limit - digit) / 10) return false;
        value = value * 10 + digit;
    }
    *cursor = p;
    *whole = value;
    return true;
}
static bool group_line_fraction(const char **cursor, const char *close,
                                int64_t *fraction)
{
    const char *p = *cursor;
    *fraction = 0;
    if (p >= close || *p != '.') return true;
    p++;
    unsigned digits = 0;
    while (p < close && *p >= '0' && *p <= '9') {
        if (++digits > 3) return false;
        *fraction = *fraction * 10 + (*p++ - '0');
    }
    if (digits == 0) return false;
    while (digits++ < 3) *fraction *= 10;
    *cursor = p;
    return true;
}
static bool group_line_seconds_value(const char *seconds, const char *close,
                                     int64_t *ms_out)
{
    const char *p = seconds;
    int64_t whole = 0, fraction = 0;
    if (!group_line_whole(&p, close, &whole) ||
        !group_line_fraction(&p, close, &fraction) ||
        p >= close || *p != 's' || p + 1 != close)
        return false;
    if (whole == INT64_MAX / 1000 && fraction > INT64_MAX % 1000)
        return false;
    *ms_out = whole * 1000 + fraction;
    return true;
}
bool zcl_dev_proof_timing_parse_group_line(const char *line, char *group,
                                           size_t group_size, int64_t *ms)
{
    static const char marker[] = "==================== ";
    if (!group_line_args_present(line, group, group_size, ms)) return false;
    if (strncmp(line, marker, sizeof(marker) - 1) != 0) return false;
    const char *name = line + sizeof(marker) - 1;
    const char *open = strstr(name, " (");
    if (!open || open == name) return false;
    size_t name_len = (size_t)(open - name);
    if (name_len >= group_size) return false;
    const char *status = open + 2;
    /* Require the complete status field, including its comma delimiter. */
    if (strncmp(status, "PASS,", 5) != 0) return false;
    const char *close = strstr(status, ") ====");
    if (!close) return false;
    const char *seconds = group_line_seconds_field(status, close);
    if (!seconds) return false;
    int64_t value = 0;
    if (!group_line_seconds_value(seconds, close, &value)) return false;
    memcpy(group, name, name_len);
    group[name_len] = '\0';
    *ms = value;
    return true;
}

/* Discard an entire malformed line, never interpret a continuation as a banner. */
static bool timing_log_line(FILE *f, char line[TIMING_LINE_MAX])
{
    size_t n = 0;
    for (int c; (c = fgetc(f)) != EOF;) {
        if (c == '\n') {
            if (n < TIMING_LINE_MAX) {
                line[n] = 0;
                return true;
            }
            n = 0;
        } else if (!c) n = TIMING_LINE_MAX;
        else if (n < TIMING_LINE_MAX) line[n++] = (char)c;
    }
    if (n == 0 || n == TIMING_LINE_MAX || ferror(f)) return false;
    line[n] = '\0';
    return true;
}

size_t zcl_dev_proof_timing_ingest_test_log(const char *state_dir,
                                            const char *log_path)
{
    if (!log_path) return 0;
    FILE *f = fopen(log_path, "rb");
    if (!f) return 0;
    struct timing_state *state = timing_begin(state_dir, true);
    if (!state) {
        fclose(f);
        return 0;
    }
    struct timing_table *table = &state->table;
    char line[TIMING_LINE_MAX];
    char group[PROOF_TIMING_KEY_MAX];
    size_t noted = 0;
    int64_t observed = 0;
    while (timing_log_line(f, line)) {
        if (!zcl_dev_proof_timing_parse_group_line(line, group, sizeof(group),
                                                   &observed))
            continue;
        if (timing_add(table, group, observed)) noted++;
    }
    bool clean = !ferror(f);
    if (fclose(f) != 0) clean = false;
    bool stored = clean && noted && timing_store(state);
    timing_close(state);
    return stored ? noted : 0;
}

/* ── Budgets ───────────────────────────────────────────────────────────── */

/* Budget increments are nonnegative; saturation keeps an overflowing
 * historical total conservative until budget_make applies its ceiling. */
static int64_t budget_add(int64_t value, int64_t increment)
{
    if (value > INT64_MAX - increment) return INT64_MAX;
    return value + increment;
}
struct zcl_dev_proof_budget zcl_dev_proof_test_budget(const char *state_dir,
                                                      const char *groups_csv,
                                                      uint32_t groups)
{
    struct timing_state *state = timing_begin(state_dir, false);
    struct timing_table *table = state ? &state->table : NULL;
    int64_t planned = 0;
    uint32_t counted = 0;
    if (groups_csv && *groups_csv) {
        const char *scan = groups_csv;
        while (*scan) {
            const char *end = strchr(scan, ',');
            size_t len = end ? (size_t)(end - scan) : strlen(scan);
            char key[PROOF_TIMING_KEY_MAX];
            if (len && len < sizeof(key)) {
                memcpy(key, scan, len);
                key[len] = '\0';
                const struct timing_row *row =
                    table ? timing_find(table, key) : NULL;
                int64_t add = row && row->count ? allowance_from_samples(row)
                                                 : PROOF_TEST_GROUP_DEFAULT_MS;
                planned = budget_add(planned, add);
                counted++;
            }
            if (!end) break;
            scan = end + 1;
        }
    }
    timing_close(state);
    /* A selector we could not read is never a reason to shrink the budget. */
    if (counted < groups)
        planned = budget_add(planned, (int64_t)(groups - counted) * PROOF_TEST_GROUP_DEFAULT_MS);
    return zcl_dev_proof_budget_make(budget_add(planned, PROOF_TEST_FLOOR_MS),
                                     PROOF_TEST_FLOOR_MS);
}

struct zcl_dev_proof_budget zcl_dev_proof_step_budget(const char *state_dir,
                                                      const char *key,
                                                      int64_t fallback_ms)
{
    int64_t planned =
        zcl_dev_proof_timing_allowance_ms(state_dir, key, fallback_ms);
    return zcl_dev_proof_budget_make(budget_add(planned, PROOF_STEP_FLOOR_MS),
                                     PROOF_STEP_FLOOR_MS);
}

/* ── The record a person reads afterwards ──────────────────────────────── */

bool zcl_dev_proof_phase_note(const char *phases_path, const char *field,
                              const char *value)
{
    if (!phases_path || !field || !value) return false;
    FILE *f = fopen(phases_path, "a");
    if (!f) return false;
    int written = fprintf(f, "%s=%s\n", field, value);
    bool ok = written > 0 && fflush(f) == 0;
    return fclose(f) == 0 && ok;
}

bool zcl_dev_proof_phase_record(const char *phases_path, const char *step,
                                const struct zcl_dev_proof_step_report *report)
{
    if (!phases_path || !step || !report) return false;
    FILE *f = fopen(phases_path, "a");
    if (!f) return false;
    int written = fprintf(
        f,
        "step=%s budget_ms=%lld elapsed_ms=%lld last_progress_age_ms=%lld "
        "cause=%s exit=%d",
        step, (long long)report->budget_ms, (long long)report->elapsed_ms,
        (long long)report->last_progress_age_ms,
        zcl_dev_proof_kill_cause_name(report->cause), report->rc);
    bool ok = written > 0;
    if (ok && report->cpu_available)
        ok = fprintf(f, " cpu_user_us=%lld cpu_system_us=%lld",
                     (long long)report->cpu_user_us,
                     (long long)report->cpu_system_us) > 0;
    if (ok) ok = fputc('\n', f) != EOF;
    if (ok) ok = fflush(f) == 0;
    return fclose(f) == 0 && ok;
}

/* ── Running one step under the watch ──────────────────────────────────── */

#if !defined(_WIN32)

static bool log_progress_mark(const char *path, int64_t *size, int64_t *mtime)
{
    struct stat st;
    if (stat(path, &st) != 0) return false;
    bool moved = (int64_t)st.st_size != *size ||
                 (int64_t)st.st_mtime != *mtime;
    *size = (int64_t)st.st_size;
    *mtime = (int64_t)st.st_mtime;
    return moved;
}

static bool proof_step_prepare(struct zcl_dev_proof_step *step, const char *root,
                                 const char *log_path, const char *const argv[],
                                 const struct zcl_dev_proof_budget *budget)
{
    if (!step || !root || !log_path || !argv || !budget_valid(budget)) return false;
    memset(step, 0, sizeof(*step));
    if (zcl_devloop_process_cancel_requested()) {
        step->report.cause = ZCL_DEV_PROOF_KILL_CANCELLED;
        step->report.rc = 130;
        return false;
    }
    if (snprintf(step->log_path, sizeof(step->log_path), "%s", log_path) >=
        (int)sizeof(step->log_path))
        return false;
    step->budget = *budget;
    step->report.budget_ms = budget->budget_ms;
    step->seen_size = -1;
    step->seen_mtime = -1;
    return true;
}

/* The worker points ZCC_DIR at its private proof state (<state>/zcc.<pair>),
 * which confinement denies writes to; unset, zcc falls back to $HOME/.cache/zcc,
 * also denied. The child's compile cache and the vendor build's $ZCC_DIR/vendor
 * must live in the writable scratch instead. zcc and build_vendor.sh mkdir -p
 * their own subdirectories, so an existing, owner-held 0700 directory that is
 * not a symlink is all the child needs. The parent formats and validates the
 * path before forking, so an empty or truncated scratch fails closed with an
 * errno reason and never spawns a child that could touch the filesystem. */
static bool proof_step_zcc_dir(const struct zcl_dev_proof_rootless_policy *policy,
                               char *zcc_dir, size_t zcc_cap)
{
    if (!policy->scratch_rw_dir || !policy->scratch_rw_dir[0]) {
        errno = EINVAL;
        return false;
    }
    int n = snprintf(zcc_dir, zcc_cap, "%s/zcc", policy->scratch_rw_dir);
    if (n < 0 || (size_t)n >= zcc_cap) {
        errno = ENAMETOOLONG;
        return false;
    }
    return true;
}

/* The confined child's environment, assembled in the parent. TMPDIR and
 * ZCC_DIR (and, when Git isolation is on, GIT_CONFIG_GLOBAL) are appended
 * here, before the fork, so the child installs them with one pointer write:
 * setenv allocates and is not async-signal-safe, and a forked child can
 * deadlock if another thread held the allocator or environment lock at
 * fork(). The two owned strings are formatted once; every other entry is a
 * borrowed pointer into the parent's environ, which nothing mutates between
 * this build and the fork. */
struct proof_child_env {
    char **entries; /* NULL-terminated: borrowed environ entries, then owned */
    char *tmpdir;   /* owned: TMPDIR=<scratch_rw_dir> */
    char *zcc;      /* owned: ZCC_DIR=<zcc_dir> */
};

extern char **environ;

/* The names the policy overrides are dropped from the copy so the appended
 * values are the ones the exec'd image resolves: a duplicate leaves the
 * answer to whichever entry getenv happens to match first. */
static bool proof_child_env_replaced(const char *entry, bool isolate_git)
{
    return strncmp(entry, "TMPDIR=", sizeof("TMPDIR=") - 1) == 0 ||
           strncmp(entry, "ZCC_DIR=", sizeof("ZCC_DIR=") - 1) == 0 ||
           (isolate_git &&
            strncmp(entry, "GIT_CONFIG_GLOBAL=",
                    sizeof("GIT_CONFIG_GLOBAL=") - 1) == 0);
}

static char *proof_child_env_entry(const char *name, const char *value)
{
    size_t cap = strlen(name) + strlen(value) + 2;
    char *entry = zcl_calloc(1, cap, "dev_proof_child_env_entry");
    if (!entry) return NULL;
    (void)snprintf(entry, cap, "%s=%s", name, value);
    return entry;
}

/* Fails closed: a step whose environment cannot be built is refused in the
 * parent, with a reportable outcome, and never forks a child. */
static bool proof_step_child_env_build(struct proof_child_env *env,
                                       const struct zcl_dev_proof_rootless_policy *policy,
                                       const char *zcc_dir)
{
    static char git_isolated[] = "GIT_CONFIG_GLOBAL=/dev/null";
    const bool isolate = policy->isolate_git_config;
    size_t keep = 0;
    for (char **e = environ; *e; e++)
        if (!proof_child_env_replaced(*e, isolate)) keep++;
    env->entries = zcl_calloc(keep + 4, sizeof(char *), "dev_proof_child_env");
    env->tmpdir = proof_child_env_entry("TMPDIR", policy->scratch_rw_dir);
    env->zcc = proof_child_env_entry("ZCC_DIR", zcc_dir);
    if (!env->entries || !env->tmpdir || !env->zcc) return false;
    size_t n = 0;
    for (char **e = environ; *e; e++)
        if (!proof_child_env_replaced(*e, isolate)) env->entries[n++] = *e;
    env->entries[n++] = env->tmpdir;
    env->entries[n++] = env->zcc;
    if (isolate) env->entries[n++] = git_isolated;
    env->entries[n] = NULL;
    return true;
}

/* Parent-side only: the fork gave the child its own copy of these pages, so
 * releasing here cannot reach a child that still needs them. */
static void proof_step_child_env_release(struct proof_child_env *env)
{
    free(env->tmpdir);
    free(env->zcc);
    free(env->entries);
    *env = (struct proof_child_env){0};
}

/* Post-fork the child adds only syscalls (mkdir/open/fstat/fchmod): the
 * environment was assembled by the parent before the fork, so there is no
 * post-fork setenv, no allocation, no free, no printf machinery — even the
 * failure message is a static write. */
static void proof_step_child_zcc_dir(const char *zcc_dir)
{
    static const char failed[] = "proof step: zcc scratch setup failed\n";
    if (!platform_private_directory_ensure(zcc_dir)) {
        ssize_t n = write(STDERR_FILENO, failed, sizeof(failed) - 1);
        (void)n;
        _exit(126);
    }
}

static void proof_step_child_confine(
    const struct zcl_dev_proof_rootless_policy *policy, const char *zcc_dir)
{
    char why[256];
    /* Confinement precedes the mkdir: Landlock validates the policy and
     * denies the child first, so a rejected policy can never touch the
     * filesystem, and the ensure then proves the grant is live before exec. */
    if (!zcl_dev_proof_rootless_confine_child(policy, why, sizeof(why))) {
        (void)dprintf(STDERR_FILENO, "proof step: rootless confinement failed: %s\n", why);
        _exit(126);
    }
    proof_step_child_zcc_dir(zcc_dir);
}

static void proof_step_child_stdio(const char *log_path, int log_flags,
                                   int failure_rc)
{
    int fd = open(log_path, O_WRONLY | O_CREAT | O_CLOEXEC | log_flags, 0600);
    if (fd < 0 || dup2(fd, STDOUT_FILENO) < 0 ||
        dup2(fd, STDERR_FILENO) < 0)
        _exit(failure_rc);
    if (fd > STDERR_FILENO) close(fd);
    int input = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (input < 0 || dup2(input, STDIN_FILENO) < 0) {
        (void)dprintf(STDERR_FILENO,
                      "proof step: inert stdin setup failed: %s\n",
                      strerror(errno));
        _exit(failure_rc);
    }
    if (input > STDERR_FILENO) close(input);
}

static void proof_step_child_exec(const char *root, const char *log_path,
                                   const char *const argv[],
                                   int executable_fd,
                                   const struct zcl_dev_proof_rootless_policy *policy,
                                   const char *zcc_dir,
                                   char **child_env)
{
    const int failure_rc = policy ? 126 : 127;
    if (setsid() < 0 || chdir(root) != 0) _exit(failure_rc);
    struct rlimit stack = {.rlim_cur = RLIM_INFINITY,
                           .rlim_max = RLIM_INFINITY};
    (void)setrlimit(RLIMIT_STACK, &stack);
    proof_step_child_stdio(log_path, policy ? O_EXCL : O_TRUNC, failure_rc);
    /* A sandbox does not revoke inherited descriptors. Keep only the log,
     * inert stdin, and the exact executable until exec. */
    if (!(executable_fd >= 0
              ? os_proc_close_inherited_fds_except(executable_fd)
              : os_proc_close_inherited_fds())) {
        (void)dprintf(STDERR_FILENO,
                      "proof step: descriptor confinement failed: %s\n",
                      strerror(errno));
        _exit(failure_rc);
    }
    /* One pointer write, async-signal-safe where setenv is not: swap in the
     * environment the parent assembled before the fork. It happens before
     * confinement so the helper's Git-isolation check finds the prebuilt
     * /dev/null value already in environ and makes no post-fork setenv,
     * and the parent's release of the original pages never reaches this
     * copy. */
    if (child_env) environ = child_env;
    if (policy) proof_step_child_confine(policy, zcc_dir);
    if (executable_fd >= 0) {
        platform_execve_fd(executable_fd, (char *const *)argv, environ);
    } else {
        execvp(argv[0], (char *const *)argv);
    }
    _exit(failure_rc);
}

/* Pre-fork refusal setup: formats the child's zcc scratch path and validates
 * the exact-executable image, so every policy or descriptor refusal happens
 * in the parent, with a reportable reason, and never reaches a child that
 * could touch the filesystem. */
static bool proof_step_preflight(struct zcl_dev_proof_step *step, int executable_fd,
                                 const struct zcl_dev_proof_rootless_policy *policy,
                                 char *zcc_dir, size_t zcc_cap)
{
    if (policy && !proof_step_zcc_dir(policy, zcc_dir, zcc_cap)) {
        (void)fprintf(stderr, "proof step: rootless zcc scratch is unusable: %s\n",
                      strerror(errno));
        step->report.rc = -1;
        step->finished = true;
        return false;
    }
    if (executable_fd >= 0) {
        struct stat image;
        if (executable_fd <= STDERR_FILENO ||
            fstat(executable_fd, &image) != 0 || !S_ISREG(image.st_mode) ||
            !(image.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH))) {
            step->report.rc = -1;
            step->finished = true;
            return false;
        }
    }
    return true;
}

static bool proof_step_start_impl(struct zcl_dev_proof_step *step,
                                  const char *root, const char *log_path,
                                  const char *const argv[],
                                  const struct zcl_dev_proof_budget *budget,
                                  int executable_fd,
                                  const struct zcl_dev_proof_rootless_policy *policy)
{
    char zcc_dir[PATH_MAX];
    if (!proof_step_prepare(step, root, log_path, argv, budget)) return false;
    if (!proof_step_preflight(step, executable_fd, policy, zcc_dir, sizeof(zcc_dir)))
        return false;
#if defined(__APPLE__)
    if (executable_fd >= 0 && !policy) {
        int64_t child = -1;
        if (!zcl_devloop_process_spawn_fd_attested(root, executable_fd, argv,
                                                    log_path, &child)) {
            if (errno == ECANCELED ||
                zcl_devloop_process_cancel_requested()) {
                step->report.cause = ZCL_DEV_PROOF_KILL_CANCELLED;
                step->report.rc = 130;
            } else {
                step->report.rc = -1;
            }
            step->finished = true;
            return false;
        }
        step->child = child;
        step->started = true;
        step->started_us = platform_time_monotonic_us();
        step->last_progress_us = step->started_us;
        return true;
    }
#endif
    /* Built before the fork so the child never calls setenv; see
     * proof_step_child_env_build. Released in the parent on both the fork
     * error and success paths — the child kept its own copy of the pages. */
    struct proof_child_env child_env = {0};
    if (policy && !proof_step_child_env_build(&child_env, policy, zcc_dir)) {
        proof_step_child_env_release(&child_env);
        (void)fprintf(stderr,
                      "proof step: cannot build the confined child's environment\n");
        step->report.rc = -1;
        step->finished = true;
        return false;
    }
    pid_t child = fork();
    if (child < 0) {
        proof_step_child_env_release(&child_env);
        step->report.rc = -1;
        step->finished = true;
        return false;
    }
    if (child == 0)
        proof_step_child_exec(root, log_path, argv, executable_fd, policy,
                              policy ? zcc_dir : NULL,
                              policy ? child_env.entries : NULL);
    proof_step_child_env_release(&child_env);
    step->child = (int64_t)child;
    step->started = true;
    step->started_us = platform_time_monotonic_us();
    step->last_progress_us = step->started_us;
    return true;
}

bool zcl_dev_proof_step_start(struct zcl_dev_proof_step *step,
                              const char *root, const char *log_path,
                              const char *const argv[],
                              const struct zcl_dev_proof_budget *budget)
{
    return proof_step_start_impl(step, root, log_path, argv, budget, -1, NULL);
}

bool zcl_dev_proof_step_start_confined(
    struct zcl_dev_proof_step *step, const char *root, const char *log_path,
    const char *const argv[], const struct zcl_dev_proof_budget *budget,
    const struct zcl_dev_proof_rootless_policy *policy)
{
    return policy && proof_step_start_impl(step, root, log_path, argv, budget,
                                           -1, policy);
}

bool zcl_dev_proof_step_start_fd(struct zcl_dev_proof_step *step,
                                 const char *root, const char *log_path,
                                 const char *const argv[],
                                 const struct zcl_dev_proof_budget *budget,
                                 int executable_fd)
{
    if (executable_fd < 0) {
        errno = EINVAL;
        return false;
    }
    return proof_step_start_impl(step, root, log_path, argv, budget,
                                  executable_fd, NULL);
}

static int proof_step_wait_owned(pid_t child, siginfo_t *info)
{
    int rc;
    do { rc = waitid(P_PID, (id_t)child, info, WEXITED | WNOHANG | WNOWAIT); }
    while (rc != 0 && errno == EINTR);
    if (rc != 0) zcl_devloop_process_cleanup_uncertain_mark();
    return rc;
}

#if defined(__linux__) || defined(__APPLE__)
static bool usage_us(int64_t sec, int64_t us, int64_t *out)
{
    if (sec < 0 || us < 0 || us >= 1000000 || sec > (INT64_MAX - us) / 1000000)
        return false;
    *out = sec * 1000000 + us;
    return true;
}

static void proof_step_usage(struct zcl_dev_proof_step_report *report,
                             const struct rusage *usage)
{
    int64_t user = 0, system = 0;
    report->cpu_available = usage_us(usage->ru_utime.tv_sec, usage->ru_utime.tv_usec, &user) &&
                            usage_us(usage->ru_stime.tv_sec, usage->ru_stime.tv_usec, &system);
    report->cpu_user_us = report->cpu_available ? user : 0;
    report->cpu_system_us = report->cpu_available ? system : 0;
}

#if defined(ZCL_TESTING)
void zcl_dev_proof_test_cpu_sample(struct zcl_dev_proof_step_report *report,
                                   int64_t user_s, int64_t user_us,
                                   int64_t system_s, int64_t system_us)
{
    struct rusage usage = {0};
    usage.ru_utime.tv_sec = user_s; usage.ru_utime.tv_usec = user_us;
    usage.ru_stime.tv_sec = system_s; usage.ru_stime.tv_usec = system_us;
    proof_step_usage(report, &usage);
}
#endif
#endif

static pid_t proof_step_wait_usage(pid_t child, int *status, int flags,
                                   struct zcl_dev_proof_step_report *report)
{
#if defined(__linux__) || defined(__APPLE__)
    struct rusage usage = {0};
    pid_t got = wait4(child, status, flags, &usage);
    if (got == child && report) proof_step_usage(report, &usage);
    return got;
#else
    (void)report;
    return waitpid(child, status, flags);
#endif
}

static bool proof_step_reap_owned(pid_t child, int *status,
                                  struct zcl_dev_proof_step_report *report)
{
    pid_t got;
    do { got = proof_step_wait_usage(child, status, 0, report); } while (got < 0 && errno == EINTR);
    if (got == child) return true;
    zcl_devloop_process_cleanup_uncertain_mark();
    return false;
}
#if defined(ZCL_TESTING)
bool zcl_dev_proof_test_reap_invalid(void)
{ int status; return proof_step_reap_owned(getpid(), &status, NULL); }
#endif

void zcl_dev_proof_step_cancel(struct zcl_dev_proof_step *step)
{
    if (!step || !step->started || step->finished) return;
    pid_t child = (pid_t)step->child;
    siginfo_t info = {0};
    if (proof_step_wait_owned(child, &info) != 0) {
        step->report.rc = -1; step->finished = true; return;
    }
    (void)kill(-child, SIGTERM);
    (void)kill(child, SIGTERM);
    platform_sleep_ms(100);
    memset(&info, 0, sizeof(info));
    if (proof_step_wait_owned(child, &info) != 0) {
        step->report.rc = -1; step->finished = true; return;
    }
    (void)kill(-child, SIGKILL);
    (void)kill(child, SIGKILL);
    int status;
    if (!proof_step_reap_owned(child, &status, &step->report)) {
        step->report.rc = -1; step->finished = true; return;
    }
    step->report.cause = ZCL_DEV_PROOF_KILL_CANCELLED;
    step->report.rc = 130;
    step->report.elapsed_ms = (platform_time_monotonic_us() - step->started_us) / 1000;
    step->finished = true;
}

static bool proof_step_poll_live(struct zcl_dev_proof_step *step, pid_t child)
{
    int64_t now_us = platform_time_monotonic_us();
    if (log_progress_mark(step->log_path, &step->seen_size, &step->seen_mtime))
        step->last_progress_us = now_us;
    step->report.elapsed_ms = (now_us - step->started_us) / 1000;
    step->report.last_progress_age_ms = (now_us - step->last_progress_us) / 1000;
    enum zcl_dev_proof_kill_cause cause = zcl_dev_proof_budget_verdict(
        &step->budget, step->report.elapsed_ms, step->report.last_progress_age_ms);
    if (zcl_devloop_process_cancel_requested()) cause = ZCL_DEV_PROOF_KILL_CANCELLED;
    if (cause == ZCL_DEV_PROOF_KILL_NONE) return false;
    step->report.cause = cause;
    (void)kill(-child, SIGTERM); (void)kill(child, SIGTERM);
    platform_sleep_ms(100);
    (void)kill(-child, SIGKILL); (void)kill(child, SIGKILL);
    int status;
    if (!proof_step_reap_owned(child, &status, &step->report)) {
        step->report.rc = -1; step->finished = true; return true;
    }
    step->report.rc = cause == ZCL_DEV_PROOF_KILL_CANCELLED ? 130 : 124;
    step->finished = true; return true;
}

bool zcl_dev_proof_step_poll_deferred(struct zcl_dev_proof_step *step)
{
    if (!step || !step->started || step->finished) return true;
    siginfo_t info = {0};
    if (waitid(P_PID, (id_t)step->child, &info, WEXITED | WNOHANG | WNOWAIT) != 0) {
        if (errno == EINTR) return false;
        zcl_devloop_process_cleanup_uncertain_mark();
        step->report.rc = -1; step->finished = true; return true;
    }
    if (info.si_pid != 0) return true;
    return proof_step_poll_live(step, (pid_t)step->child);
}

bool zcl_dev_proof_step_poll(struct zcl_dev_proof_step *step)
{
    if (!step || !step->started) return true;
    if (step->finished) return true;
    int status = 0;
    pid_t child = (pid_t)step->child;
    pid_t got = proof_step_wait_usage(child, &status, WNOHANG, &step->report);
    if (got == child) {
        int64_t now_us = platform_time_monotonic_us();
        (void)log_progress_mark(step->log_path, &step->seen_size,
                                &step->seen_mtime);
        step->report.elapsed_ms = (now_us - step->started_us) / 1000;
        step->report.last_progress_age_ms = 0;
        if (WIFEXITED(status)) step->report.rc = WEXITSTATUS(status);
        else
            step->report.rc =
                WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1;
        step->finished = true;
        return true;
    }
    if (got < 0 && errno != EINTR) {
        zcl_devloop_process_cleanup_uncertain_mark();
        step->report.rc = -1;
        step->finished = true;
        return true;
    }
    return proof_step_poll_live(step, child);
}

size_t zcl_dev_proof_steps_wait(struct zcl_dev_proof_step *steps, size_t count)
{
    if (!steps) return 0;
    for (;;) {
        bool pending = false;
        for (size_t i = 0; i < count; i++) {
            if (!steps[i].started || steps[i].finished) continue;
            if (!zcl_dev_proof_step_poll(&steps[i])) pending = true;
        }
        if (!pending) break;
        platform_sleep_ms(20);
    }
    /* Fail closed on the first step that did not succeed, in the order the
     * caller listed them, so a concurrent proof reports the same failure a
     * sequential one would have. */
    for (size_t i = 0; i < count; i++)
        if (steps[i].started && steps[i].report.rc != 0) return i;
    return count;
}

int zcl_dev_proof_run_watched(const char *root, const char *log_path,
                              const char *const argv[],
                              const struct zcl_dev_proof_budget *budget,
                              struct zcl_dev_proof_step_report *report)
{
    struct zcl_dev_proof_step step = {0};
    if (!zcl_dev_proof_step_start(&step, root, log_path, argv, budget)) {
        int rc = step.report.rc != 0 ? step.report.rc : -1;
        if (report) {
            *report = step.report;
            report->budget_ms = budget ? budget->budget_ms : 0;
            report->rc = rc;
        }
        return rc;
    }
    (void)zcl_dev_proof_steps_wait(&step, 1);
    if (report) *report = step.report;
    return step.report.rc;
}

#endif /* !_WIN32 */

bool zcl_dev_proof_step_start_exact_confined(
    struct zcl_dev_proof_step *step, const char *root, const char *log_path,
    const char *const argv[], const struct zcl_dev_proof_budget *budget,
    int executable_fd, const struct zcl_dev_proof_rootless_policy *policy)
{
#if defined(_WIN32)
    (void)step; (void)root; (void)log_path; (void)argv;
    (void)budget; (void)executable_fd; (void)policy;
    return false;
#elif defined(__APPLE__)
    /* macOS has no exact-FD exec after applying Seatbelt in the child. */
    (void)step; (void)root; (void)log_path; (void)argv;
    (void)budget; (void)executable_fd; (void)policy;
    errno = ENOTSUP;
    return false;
#else
    if (executable_fd < 0 || !policy) { errno = EINVAL; return false; }
    return proof_step_start_impl(step, root, log_path, argv, budget,
                                 executable_fd, policy);
#endif
}

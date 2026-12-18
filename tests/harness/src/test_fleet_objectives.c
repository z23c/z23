/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ACCEPTANCE BAR for fleet.objectives
 * (tools/command/native_fleet_objectives*.c).
 *
 * Every path a producer reads is overridable, so the whole leaf runs against
 * fixtures built here. Nothing asserts a clock-dependent
 * value: the day and window readers take their clock from options.now, and
 * the git readers run over a throwaway repo whose commits carry dated
 * GIT_COMMITTER_DATE values.
 */

#include "test/test_core.h"
#include "base/safe_alloc.h"

#include "command/native_command.h"
#include "command/native_fleet_objectives.h"
#include "config/cli_lane_defaults.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "util/boot_phase.h"
#include "util/boot_status.h"
#include "util/spawn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/time.h>

#define FOX_PATH "fleet.objectives"

/* ── fixture helpers ─────────────────────────────────────────────────── */

static bool fox_write(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    size_t len;
    bool wrote;
    if (!f)
        return false;
    len = strlen(text);
    wrote = fwrite(text, 1, len, f) == len;
    return fclose(f) == 0 && wrote;
}

static bool fox_mkdir(const char *path) { return mkdir(path, 0700) == 0; }

/* One catalog row's line count of 'X' repeated, terminated, to push a lintc
 * fixture file over or under the 1500-line ceiling without a real source
 * file. */
static bool fox_write_n_lines(const char *path, int64_t n)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    for (int64_t i = 0; i < n; i++) {
        if (fputs("x\n", f) < 0) {
            (void)fclose(f);
            return false;
        }
    }
    return fclose(f) == 0;
}

static bool fox_set_mtime(const char *path, long sec)
{
    struct timeval tv[2] = {{sec, 0}, {sec, 0}};
    return utimes(path, tv) == 0;
}

/* One proof attempt in the layout the proof writes it: <dir>/<name>/logs/
 * holding phases.txt, <key>.lint.log and <key>.test.log, where the attempt
 * directory is named <key>.<random> exactly as the proof names it. An in-flight
 * attempt has no dimension_lint_and_test row. The lint and test logs carry
 * decoy lines (the budget NOTE, an indented child suite line) that a reader
 * must not mistake for the wall lines. */
static bool fox_attempt(const char *dir, const char *name, bool complete,
                        long long cumulative_ms, long long lint_ms,
                        const char *test_wall_s, long mtime)
{
    char path[1400], logs[1200], attempt[1100], text[4096];
    size_t n;
    char key[200];
    const char *dot = strrchr(name, '.');
    (void)snprintf(key, sizeof(key), "%.*s", dot ? (int)(dot - name) : (int)strlen(name), name);
    (void)snprintf(attempt, sizeof(attempt), "%s/%s", dir, name);
    (void)snprintf(logs, sizeof(logs), "%s/logs", attempt);
    if (!fox_mkdir(attempt) || !fox_mkdir(logs))
        return false;
    n = (size_t)snprintf(
        text, sizeof(text),
        "zcl.dev_proof_phase.v1 worktree_exact_root               167 ms  "
        "(cumulative      167 ms)\n"
        "zcl.dev_proof_phase.v1 prefork_inputs_and_build       202395 ms  "
        "(cumulative   972798 ms)\n");
    if (complete)
        (void)snprintf(text + n, sizeof(text) - n,
                       "zcl.dev_proof_phase.v1 dimension_lint_and_test "
                       "%10lld ms  (cumulative %10lld ms)\n",
                       cumulative_ms - 972798, cumulative_ms);
    (void)snprintf(path, sizeof(path), "%s/phases.txt", logs);
    if (!fox_write(path, text) || !fox_set_mtime(path, mtime))
        return false;
    (void)snprintf(text, sizeof(text),
        "make[1]: warning: jobserver unavailable: using -j1.\n"
        "PASS check-toolchain                               1607 ms\n"
        "\xe2\x94\x80\xe2\x94\x80 lint timing: 222 gates, wall %lld ms, jobs 21 "
        "\xe2\x94\x80\xe2\x94\x80\n"
        "z23-lint run: NOTE \xe2\x80\x94 wall 539041 ms exceeds the 75s soft "
        "budget\n", lint_ms);
    (void)snprintf(path, sizeof(path), "%s/%s.lint.log", logs, key);
    if (!fox_write(path, text))
        return false;
    (void)snprintf(text, sizeof(text),
        "    image child: ALL TESTS PASSED \xe2\x80\x94 0/1 groups failed, 0 "
        "skipped (97.9s wall, 1 workers)\n"
        "ALL TESTS PASSED \xe2\x80\x94 0/1359 groups failed, 0 skipped "
        "(%ss wall, 28 workers) [--exact filtered]\n"
        "    image child: ALL TESTS PASSED \xe2\x80\x94 0/1 groups failed, 0 "
        "skipped (5.7s wall, 1 workers)\n", test_wall_s);
    (void)snprintf(path, sizeof(path), "%s/%s.test.log", logs, key);
    return fox_write(path, text);
}

/* ── a throwaway git repo with dated commits ───────────────────────── */

static int fox_git(const char *repo, const char *a, const char *b,
                   const char *c, const char *d)
{
    const char *argv[] = {"git", "-C", repo, "-c", "user.name=fixture",
                          "-c", "user.email=fixture@example.invalid",
                          "-c", "commit.gpgsign=false", a, b, c, d, NULL};
    char out[4096];
    return zcl_spawn_capture(argv, out, sizeof(out), 20000);
}

/* Writes `rel` with a fresh body and commits it at unix time `when`. */
static bool fox_commit(const char *repo, const char *rel, long long when,
                       int serial)
{
    char path[1200], body[32], date[64];
    bool ok;
    (void)snprintf(path, sizeof(path), "%s/%s", repo, rel);
    (void)snprintf(body, sizeof(body), "%d\n", serial);
    (void)snprintf(date, sizeof(date), "%lld +0000", when);
    if (!fox_write(path, body))
        return false;
    (void)setenv("GIT_AUTHOR_DATE", date, 1);
    (void)setenv("GIT_COMMITTER_DATE", date, 1);
    ok = fox_git(repo, "add", rel, NULL, NULL) == 0 &&
         fox_git(repo, "commit", "-q", "-m", "fixture") == 0;
    (void)unsetenv("GIT_AUTHOR_DATE");
    (void)unsetenv("GIT_COMMITTER_DATE");
    return ok;
}


/* ── one in-process invocation ──────────────────────────────────────── */

struct fox_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

/* Paths that do not exist: the product rows read these instead of asking a
 * live node, so no test depends on the machine it runs on. */
#define FOX_NO_BRIEF "/nonexistent/z23-fox/brief.json"
#define FOX_NO_DATADIR "/nonexistent/z23-fox/datadir"
#define FOX_NO_STOPWATCH "/nonexistent/z23-fox/stopwatch/history.jsonl"
#define FOX_NO_STATE "/nonexistent/z23-fox/state"

static void fox_begin_bare(struct fox_call *c)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    c->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), FOX_PATH, NULL);
    zcl_command_reply_init(&c->reply, ZCL_OBJECTIVES_SCHEMA);
}

static void fox_set(struct fox_call *c, const char *key, const char *value)
{
    if (value)
        (void)json_push_kv_str(&c->input, key, value);
}

static void fox_begin(struct fox_call *c)
{
    fox_begin_bare(c);
    fox_set(c, "brief", FOX_NO_BRIEF);
}

static bool fox_run(struct fox_call *c)
{
    char why[192];
    if (c->request.spec &&
        !zcl_command_registry_input_validate(c->request.spec, &c->input, why,
                                             sizeof(why))) {
        printf("[input rejected: %s] ", why);
        return false;
    }
    zcl_native_handle_fleet_objectives(&c->request, &c->reply);
    return true;
}

static void fox_end(struct fox_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static const struct json_value *fox_row(const struct fox_call *c,
                                        const char *id)
{
    const struct json_value *rows = json_get(&c->reply.data, "objectives");
    if (!rows || rows->type != JSON_ARR)
        return NULL;
    for (size_t i = 0; i < rows->num_children; i++) {
        const struct json_value *row = &rows->children[i];
        const char *rid = json_get_str(json_get(row, "id"));
        if (rid && strcmp(rid, id) == 0)
            return row;
    }
    return NULL;
}

static const char *fox_row_str(const struct json_value *row, const char *key)
{
    const char *s = json_get_str(json_get(row, key));
    return s ? s : "";
}

static int64_t fox_row_int(const struct json_value *row, const char *key)
{
    const struct json_value *v = json_get(row, key);
    return v && v->type == JSON_INT ? json_get_int(v) : -12345;
}

static int64_t fox_count_lines(const char *text)
{
    int64_t n = 0;
    for (const char *p = text; *p; p++)
        if (*p == '\n')
            n++;
    return n;
}

/* ── the fixture tree ───────────────────────────────────────────────── */

static int fox_line_read_error(void)
{
    int failures = 0;
    char root[512], path[600];
    struct zcl_objectives_options options = {0};
    struct zcl_objective_value value;
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "read_error");
    (void)snprintf(path, sizeof(path), "%s/unreadable.c", root);
    options.lintc_dir = root;
    options.baseline = path;
    TEST("objectives: a line-count read error is unmeasured") {
        ASSERT(fox_mkdir(path)); /* fgetc on a directory fails, not clean EOF. */
        value = zcl_objectives_measure(&options, "lint_families_over_ceiling");
        ASSERT(!value.measured);
        ASSERT(strstr(value.reason, path) != NULL);
        value = zcl_objectives_measure(&options, "functions_over_complexity_cap");
        ASSERT(!value.measured);
        ASSERT(value.reason[0] != '\0');
        ASSERT_EQ(rmdir(path), 0);
        ASSERT(fox_write(path, "a/x.c:f:16\n# note\na/y.c:g:17"));
        value = zcl_objectives_measure(&options, "functions_over_complexity_cap");
        ASSERT(value.measured);
        ASSERT_EQ(value.value, 2);
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

static int fox_case_ledger_extent(void)
{
    int failures = 0;
    char root[512], path[1024], raw[5000];
    const char row[] = "{\"state\":\"landed\",\"note\":\"extent\","
        "\"ts\":\"2026-09-06T10:00:00Z\",\"attempt\":1,\"started\":1788688800,"
        "\"landed_at\":1788692400}";
    const char *ids[] = {"landing_latency_s", "landing_attempts_per_train"};
    test_make_tmpdir(root, sizeof root, "fleet_objectives", "extent");
    for (size_t i = 0; i < 6; i++) {
        (void)snprintf(path, sizeof path, "%s/case%zu", root, i);
        if (i == 5) {
            ASSERT(fox_mkdir(path)); /* fopen succeeds, reading a directory fails */
        } else {
            size_t n = sizeof row - 1;
            memcpy(raw, row, n);
            if (i != 1) raw[n++] = '\n';
            if (i >= 2) {
                memcpy(raw + n, row, sizeof row - 1);
                n += sizeof row - 1;
                if (i == 2) { raw[n++] = 0; raw[n++] = 'x'; }
                if (i == 3) { memset(raw + n, ' ', 4200); n += 4200; }
                if (i == 4) raw[n - 1] = 'x'; /* unfinished JSON */
                raw[n++] = '\n';
            }
            FILE *f = fopen(path, "wb");
            ASSERT(f != NULL);
            ASSERT_EQ(fwrite(raw, 1, n, f), n);
            ASSERT_EQ(fclose(f), 0);
        }
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", path);
        ASSERT(fox_run(&c));
        for (size_t j = 0; j < 2; j++) {
            const struct json_value *v = fox_row(&c, ids[j]);
            ASSERT(v != NULL);
            ASSERT_EQ(json_get_bool(json_get(v, "measured")), i < 2);
            if (i >= 2) ASSERT(fox_row_str(v, "reason")[0] != 0);
        }
        fox_end(&c);
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

static void fox_ledger_order(const struct json_value *row, void *user)
{
    int64_t *order = user;
    *order = *order * 10 + fox_row_int(row, "n");
}

static int fox_case_ledger_blocks(void)
{
    int failures = 0;
    char root[512], path[600], raw[12288];
    /* Two padded rows put the third row's LF immediately before, on or
     * after the 8192-byte refill. The 4095-byte row limit includes LF. */
    static const struct {
        size_t third_start, third_size;
        bool lf, nul, valid;
    } cases[] = {
        {8184, 8, true, false, true},
        {8185, 8, true, false, true},
        {8186, 8, true, false, true},
        {8185, 7, false, false, true},
        {8185, 9, true, true, false},
        {8185, 4095, true, false, true},
        {8185, 4096, true, false, false},
        {8185, 4095, false, false, true},
        {8185, 4096, false, false, false},
    };
    test_make_tmpdir(root, sizeof root, "fleet_objectives", "blocks");
    (void)snprintf(path, sizeof path, "%s/outcomes.jsonl", root);
    TEST("objectives: ledger refills preserve order, record limits and EOF") {
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            size_t start = cases[i].third_start;
            size_t n = start + cases[i].third_size;
            memset(raw, ' ', n);
            memcpy(raw, "{\"n\":1}", 7);
            raw[4094] = '\n';
            memcpy(raw + 4095, "{\"n\":2}", 7);
            raw[start - 1] = '\n';
            memcpy(raw + start, "{\"n\":3}", 7);
            if (cases[i].lf) raw[n - 1] = '\n';
            if (cases[i].nul) raw[8192] = '\0';
            FILE *fp = fopen(path, "wb");
            ASSERT(fp != NULL);
            size_t wrote = fwrite(raw, 1, n, fp);
            ASSERT_EQ(fclose(fp), 0);
            ASSERT_EQ(wrote, n);
            int64_t order = 0;
            char reason[1024] = {0};
            bool ok = zcl_objectives_ledger_walk(path, fox_ledger_order, &order,
                                                  reason, sizeof reason);
            ASSERT_EQ(ok, cases[i].valid);
            ASSERT_EQ(order, ok ? 123 : 12);
            if (!ok) ASSERT(strstr(reason, "incomplete ledger") != NULL);
        }
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

/* 2026-10-22T10:00:00Z, and the UTC midnight ten hours before it. */
#define FOX_NOW 1792663200LL
#define FOX_MIDNIGHT 1792627200LL
#define FOX_DAY 86400LL

static int fox_case_landing_snapshot(void)
{
    int failures = 0;
    char root[512], path[1024];
    const char *cases[] = {
        "{\"state\":\"landed\",\"note\":\"a\",\"ts\":\"2026-09-06T10:00:00Z\",\"attempt\":1,\"started\":4,\"landed_at\":1788692400}\n",
        "{\"state\":\"landed\",\"note\":\"a\",\"ts\":\"2026-09-06T10:00:00Z\",\"attempt\":1,\"started\":4}\n",
        "{\"state\":\"failed\",\"note\":\"a\"}\n{\"state\":\"landed\",\"note\":\"a\",\"ts\":\"2026-09-06T10:00:00Z\",\"attempt\":1,\"started\":4,\"landed_at\":1788692400}\n",
        "{\"state\":\"landed\",\"note\":\"\",\"ts\":\"2026-09-06T10:00:00Z\"}\n",
        "{broken}\n", ""
    };
    const char *ids[] = {"landing_latency_s", "landing_attempts_per_train"};
    test_make_tmpdir(root, sizeof root, "fleet_objectives", "landing_snapshot");
    (void)snprintf(path, sizeof path, "%s/outcomes", root);
    TEST("objectives: paired landing snapshot preserves results and refreshes") {
        struct zcl_objectives_options o = {0};
        o.outcomes = path;
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            struct zcl_objective_value standalone[2];
            struct zcl_objectives_landing_cache cache = {0};
            ASSERT(fox_write(path, cases[i]));
            o.landing_cache = NULL;
            for (size_t j = 0; j < 2; j++)
                standalone[j] = zcl_objectives_measure(&o, ids[j]);
            o.landing_cache = &cache;
            for (size_t j = 0; j < 2; j++) {
                struct zcl_objective_value shared = zcl_objectives_measure(&o, ids[j]);
                ASSERT(shared.measured == standalone[j].measured);
                ASSERT(shared.value == standalone[j].value);
                ASSERT(strcmp(shared.reason, standalone[j].reason) == 0);
            }
        }
        struct zcl_objectives_landing_cache cache = {0};
        ASSERT(fox_write(path, cases[0]));
        o.landing_cache = &cache;
        struct zcl_objective_value a = zcl_objectives_measure(&o, ids[0]);
        ASSERT(a.measured && a.value == 3600);
        ASSERT(fox_write(path, cases[5]));
        struct zcl_objective_value b = zcl_objectives_measure(&o, ids[1]);
        ASSERT(b.measured && b.value == 1);
        o.landing_cache = NULL;
        b = zcl_objectives_measure(&o, ids[1]);
        ASSERT(!b.measured && strstr(b.reason, "no landed row"));
        PASS();
    }
    TEST("objectives: cache-hit landing reasons name the ledger on every caller") {
        const char *wait_ids[] = {"landing_latency_s", "landing_queue_wait_s",
                                  "landing_resubmit_gap_s",
                                  "landing_attempts_per_train"};
        /* No ts: the newest landed row is found but its train is not. An empty
         * ledger: the observation is not ready. Both are served from the cache
         * after the first caller and must still print a valid path. */
        const char *shapes[] = {
            "{\"state\":\"landed\",\"note\":\"a\",\"attempt\":1,\"started\":4,\"landed_at\":5}\n",
            ""
        };
        struct zcl_objectives_options o = {0};
        o.outcomes = path;
        for (size_t s = 0; s < 2; s++) {
            struct zcl_objectives_landing_cache cache = {0};
            ASSERT(fox_write(path, shapes[s]));
            o.landing_cache = &cache;
            for (size_t j = 0; j < 4; j++) {
                struct zcl_objective_value r = zcl_objectives_measure(&o, wait_ids[j]);
                ASSERT(!r.measured);
                ASSERT(strstr(r.reason, path) != NULL);
                ASSERT(strstr(r.reason, "(null)") == NULL);
            }
            ASSERT(cache.filled);
        }
        o.landing_cache = NULL;
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

static int fox_case_proof_snapshot(void)
{
    int failures = 0;
    char root[512], attempts[1024], outcomes[1024], log[1400];
    const char *ids[] = {"proof_wall_s", "proof_lint_wall_s", "proof_test_wall_s"};
    struct zcl_objectives_options o = {0};
    struct zcl_objectives_proof_cache cache = {0};
    test_make_tmpdir(root, sizeof root, "fleet_objectives", "proof_snapshot");
    (void)snprintf(attempts, sizeof attempts, "%s/attempts", root);
    (void)snprintf(outcomes, sizeof outcomes, "%s/outcomes", root);
    TEST("objectives: proof selection is shared and refreshed per request") {
        ASSERT(fox_mkdir(attempts));
        ASSERT(fox_write(outcomes, ""));
        o.attempts_dir = attempts; o.outcomes = outcomes; o.proof_cache = &cache;
        struct zcl_objective_value missing = zcl_objectives_measure(&o, ids[0]);
        ASSERT(!missing.measured && missing.reason[0]);
        ASSERT(fox_attempt(attempts, "first-base.a", true, 1000000, 2000, "3.0", 10));
        struct zcl_objective_value still_missing = zcl_objectives_measure(&o, ids[1]);
        ASSERT(!still_missing.measured && strcmp(missing.reason, still_missing.reason) == 0);
        cache = (struct zcl_objectives_proof_cache){0};
        struct zcl_objective_value initial[3];
        o.proof_cache = NULL;
        for (size_t i = 0; i < 3; i++) initial[i] = zcl_objectives_measure(&o, ids[i]);
        o.proof_cache = &cache;
        for (size_t i = 0; i < 3; i++) {
            struct zcl_objective_value current = zcl_objectives_measure(&o, ids[i]);
            ASSERT(current.measured && current.value == initial[i].value);
            ASSERT(strcmp(current.reason, initial[i].reason) == 0);
        }
        ASSERT(fox_attempt(attempts, "second-base.b", true, 1200000, 5000, "7.0", 20));
        struct zcl_objective_value shared = zcl_objectives_measure(&o, ids[0]);
        ASSERT(shared.measured && shared.value == initial[0].value);
        (void)snprintf(log, sizeof log, "%s/first-base.a/logs/first-base.lint.log", attempts);
        ASSERT(remove(log) == 0);
        shared = zcl_objectives_measure(&o, ids[1]);
        ASSERT(!shared.measured && strstr(shared.reason, "no wall line"));
        shared = zcl_objectives_measure(&o, ids[2]);
        ASSERT(shared.measured && shared.value == initial[2].value);
        cache = (struct zcl_objectives_proof_cache){0};
        shared = zcl_objectives_measure(&o, ids[0]);
        ASSERT(shared.measured && shared.value == 1200);
        o.proof_cache = NULL;
        shared = zcl_objectives_measure(&o, ids[1]);
        ASSERT(shared.measured && shared.value == 5);
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

static int fox_case_window_snapshot(void)
{
    int failures = 0;
    char root[512], path[1024];
    struct zcl_objectives_window_cache cache = {0}, fresh = {0};
    struct zcl_objectives_options o = {0};
    struct zcl_objective_value a, b;
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "window_snapshot");
    (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", root);
    o.outcomes = path; o.now = FOX_NOW; o.window_cache = &cache;
    TEST("objectives: window observation retains first ledger and time") {
        ASSERT(fox_write(path, "{\"state\":\"landed\",\"landed_at\":1792627200}\n"));
        a = zcl_objectives_measure(&o, "landed_rows_today");
        ASSERT(a.measured && a.value == 1);
        ASSERT(fox_write(path, "{\"state\":\"failed\",\"landed_at\":1792627200}\n"));
        b = zcl_objectives_measure(&o, "land_success_rate_7d");
        ASSERT(b.measured && b.value == 100);
        o.window_cache = &fresh;
        b = zcl_objectives_measure(&o, "land_success_rate_7d");
        ASSERT(b.measured && b.value == 0);
        o.window_cache = NULL;
        b = zcl_objectives_measure(&o, "landed_rows_today");
        ASSERT(b.measured && b.value == 0);
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

static int fox_case_window_failures(void)
{
    int failures = 0;
    char root[512], path[1024];
    struct zcl_objectives_window_cache cache = {0}, fresh = {0};
    struct zcl_objectives_options o = {0};
    struct zcl_objective_value a, b;
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "window_failures");
    (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", root);
    o.outcomes = path; o.now = FOX_NOW; o.window_cache = &cache;
    TEST("objectives: failed observation remains failed after repair") {
        cache = (struct zcl_objectives_window_cache){0}; o.window_cache = &cache;
        ASSERT(fox_write(path, "{broken\n"));
        a = zcl_objectives_measure(&o, "landed_rows_today");
        ASSERT(!a.measured && a.reason[0]);
        ASSERT(fox_write(path, ""));
        b = zcl_objectives_measure(&o, "land_success_rate_7d");
        ASSERT(!b.measured && strcmp(a.reason, b.reason) == 0);
        o.window_cache = NULL;
        b = zcl_objectives_measure(&o, "landed_rows_today");
        ASSERT(b.measured && b.value == 0);
        PASS();
    }
    TEST("objectives: missing and empty window observations remain distinct") {
        cache = (struct zcl_objectives_window_cache){0}; o.window_cache = &cache;
        ASSERT(remove(path) == 0);
        a = zcl_objectives_measure(&o, "landed_rows_today");
        ASSERT(!a.measured && a.reason[0]);
        ASSERT(fox_write(path, ""));
        b = zcl_objectives_measure(&o, "land_success_rate_7d");
        ASSERT(!b.measured && strcmp(a.reason, b.reason) == 0);
        fresh = (struct zcl_objectives_window_cache){0}; o.window_cache = &fresh;
        a = zcl_objectives_measure(&o, "landed_rows_today");
        b = zcl_objectives_measure(&o, "land_success_rate_7d");
        ASSERT(a.measured && a.value == 0 && !b.measured &&
               strcmp(b.reason, "no landed or failed outcome in 7 days") == 0);
        PASS();
    }
    TEST("objectives: shared window includes the exact seven-day boundary") {
        cache = (struct zcl_objectives_window_cache){0}; o.window_cache = &cache;
        ASSERT(fox_write(path, "{\"state\":\"landed\",\"ts\":\"2026-10-15T10:00:00Z\"}\n"
                               "{\"state\":\"failed\",\"ts\":\"2026-10-15T09:59:59Z\"}\n"));
        a = zcl_objectives_measure(&o, "landed_rows_today");
        b = zcl_objectives_measure(&o, "land_success_rate_7d");
        ASSERT(a.measured && a.value == 0 && b.measured && b.value == 100);
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

static int fox_case_windows(void)
{
    int failures = 0;
    char root[512], outcomes[1024], thin[1024], missing[1024], text[4096];
    struct zcl_objectives_options o = {0};
    struct zcl_objective_value v;
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "windows");
    (void)snprintf(outcomes, sizeof(outcomes), "%s/outcomes.jsonl", root);
    (void)snprintf(thin, sizeof(thin), "%s/thin.jsonl", root);
    (void)snprintf(missing, sizeof(missing), "%s/none.jsonl", root);
    /* now is 2026-10-22T10:00Z. A landed an hour ago but was submitted ten
     * days ago (landed_at wins over ts); B landed two hours ago; C is an old
     * row dated by its ts, today; D landed one second before midnight; E is
     * an old row from three days ago. F failed two days ago. G, H are ten
     * days old; I was cancelled today. */
    (void)snprintf(text, sizeof(text),
        "{\"state\":\"landed\",\"ts\":\"2026-10-12T09:00:00Z\",\"landed_at\":%lld}\n"
        "{\"state\":\"landed\",\"ts\":\"2026-10-22T08:00:00Z\",\"landed_at\":%lld}\n"
        "{\"state\":\"landed\",\"ts\":\"2026-10-22T02:00:00Z\"}\n"
        "{\"state\":\"landed\",\"ts\":\"2026-10-21T23:00:00Z\",\"landed_at\":%lld}\n"
        "{\"state\":\"landed\",\"ts\":\"2026-10-19T10:00:00Z\"}\n"
        "{\"state\":\"failed\",\"ts\":\"2026-10-20T10:00:00Z\"}\n"
        "{\"state\":\"failed\",\"ts\":\"2026-10-12T10:00:00Z\"}\n"
        "{\"state\":\"landed\",\"ts\":\"2026-10-12T10:00:00Z\"}\n"
        "{\"state\":\"cancelled\",\"ts\":\"2026-10-22T09:30:00Z\"}\n",
        FOX_NOW - 3600, FOX_NOW - 7200, FOX_MIDNIGHT - 1);
    o.now = FOX_NOW;
    o.outcomes = outcomes;
    TEST("objectives: landed_rows_today counts landed rows since UTC "
         "midnight, dated by landed_at and else ts") {
        ASSERT(fox_write(outcomes, text));
        v = zcl_objectives_measure(&o, "landed_rows_today");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 3);
        PASS();
    }
    TEST("objectives: land_success_rate_7d is landed over landed plus "
         "failed in the last 7 days") {
        v = zcl_objectives_measure(&o, "land_success_rate_7d");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 83); /* 5 landed, 1 failed in the window */
        PASS();
    }
    TEST("objectives: a window with no landed or failed row, or no ledger, "
         "is unmeasured") {
        ASSERT(fox_write(thin,
            "{\"state\":\"landed\",\"ts\":\"2026-10-12T10:00:00Z\"}\n"
            "{\"state\":\"cancelled\",\"ts\":\"2026-10-22T09:30:00Z\"}\n"));
        o.outcomes = thin;
        v = zcl_objectives_measure(&o, "land_success_rate_7d");
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "no landed or failed") != NULL);
        v = zcl_objectives_measure(&o, "landed_rows_today");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 0);
        o.outcomes = missing;
        v = zcl_objectives_measure(&o, "landed_rows_today");
        ASSERT(!v.measured);
        ASSERT(v.reason[0] != '\0');
        v = zcl_objectives_measure(&o, "land_success_rate_7d");
        ASSERT(!v.measured);
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

/* One outcomes line for the land_failure_repeats fixtures. */
static void fox_frow(char *out, size_t cap, const char *state, const char *ts,
                     const char *tip, const char *dim, const char *detail)
{
    (void)snprintf(out + strlen(out), cap - strlen(out),
                   "{\"state\":\"%s\",\"ts\":\"%s\",\"tip\":\"%s\","
                   "\"dimension\":\"%s\",\"detail\":\"%s\"}\n",
                   state, ts, tip, dim, detail);
}

static void fox_frow_log(char *out, size_t cap, const char *ts, const char *tip,
                         const char *detail, const char *log_path)
{
    (void)snprintf(out + strlen(out), cap - strlen(out),
                   "{\"state\":\"failed\",\"ts\":\"%s\",\"tip\":\"%s\","
                   "\"dimension\":\"lint\",\"log_path\":\"%s\","
                   "\"detail\":\"%s\"}\n",
                   ts, tip, log_path, detail);
}

static bool fox_capability_log(const char *path, size_t prefix, bool embedded_nul,
                               const char *source, const char *capability)
{
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return false;
    char filler[4096];
    memset(filler, 'x', sizeof(filler));
    bool ok = true;
    while (prefix > 0) {
        size_t n = prefix < sizeof(filler) ? prefix : sizeof(filler);
        ok = fwrite(filler, 1, n, fp) == n && ok;
        prefix -= n;
    }
    if (embedded_nul)
        ok = fputc(0, fp) != EOF && fputs("tail\n", fp) != EOF && ok;
    ok = fprintf(fp,
                 "check_capability_closure: VIOLATION — undeclared reach: "
                 "%s uses %s\n",
                 source, capability) >= 0 && ok;
    return fclose(fp) == 0 && ok;
}

#define FOX_TF "test test_build_fabric: FAIL at tests/x.c:382 (a) [child_proof_failed_exit_1]"

static int fox_case_repeats(void)
{
    int failures = 0;
    char root[512], path[1024], text[8192];
    struct zcl_objectives_options o = {0};
    struct zcl_objective_value v;
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "repeats");
    (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", root);
    o.outcomes = path;
    TEST("objectives: land_failure_repeats counts the most repeated key and "
         "names it") {
        text[0] = '\0';
        fox_frow(text, sizeof(text), "failed", "2026-10-22T08:00:00Z", "t1", "test", FOX_TF);
        fox_frow(text, sizeof(text), "failed", "2026-10-22T09:00:00Z", "t2", "test", FOX_TF);
        fox_frow(text, sizeof(text), "failed", "2026-10-22T10:00:00Z", "t3", "test", FOX_TF);
        fox_frow(text, sizeof(text), "failed", "2026-10-22T10:30:00Z", "t4", "test",
                 "test test_host_build: FAIL at tests/y.c:1 (b)");
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 3);
        ASSERT_STR_EQ(v.note, "test_build_fabric failed in 3 rows");
        PASS();
    }
    TEST("objectives: the key is the test group, the lint gate, or the "
         "dimension") {
        text[0] = '\0';
        fox_frow(text, sizeof(text), "failed", "2026-10-22T08:00:00Z", "t1", "lint",
                 "FAIL check-file-size-ceiling      92 ms (rc=1)");
        fox_frow(text, sizeof(text), "failed", "2026-10-22T09:00:00Z", "t2", "lint",
                 "lint check-file-size-ceiling: FAIL check-file-size-ceiling 1 ms");
        fox_frow(text, sizeof(text), "failed", "2026-10-22T09:10:00Z", "t3", "lint", "no gate");
        fox_frow(text, sizeof(text), "failed", "2026-10-22T09:20:00Z", "t4", "test",
                 "test: no FAIL line in its log");
        fox_frow(text, sizeof(text), "failed", "2026-10-22T09:30:00Z", "t5", "regen", "x");
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT_EQ(v.value, 2);
        ASSERT_STR_EQ(v.note, "check-file-size-ceiling failed in 2 rows");
        text[0] = '\0';
        for (int i = 0; i < 3; i++) {
            char tip[8];
            (void)snprintf(tip, sizeof(tip), "u%d", i);
            fox_frow(text, sizeof(text), "failed", "2026-10-22T09:00:00Z", tip,
                     "unmapped-code-change", "x");
        }
        fox_frow(text, sizeof(text), "failed", "2026-10-22T09:00:00Z", "u9", "rebase", "x");
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT_EQ(v.value, 3);
        ASSERT_STR_EQ(v.note, "unmapped-code-change failed in 3 rows");
        PASS();
    }
    TEST("objectives: capability failures repeat by source reach, not gate") {
        static const struct {
            const char *source;
            const char *capability;
        } rows[] = {
            {"engine/composition/src/boot.c", "CAP_CLOCK"},
            {"engine/composition/src/boot.c", "CAP_CLOCK"},
            {"engine/composition/src/boot_net_budgets.c", "CAP_FS_WRITE"},
            {"engine/composition/src/boot_net_budgets.c", "CAP_FS_WRITE"},
            {"tools/dev/land_preflight.c", "CAP_FS_READ"},
        };
        text[0] = '\0';
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); ++i) {
            char log[1024], violation[1024], tip[8], ts[32];
            (void)snprintf(log, sizeof(log), "%s/capability-%zu.log", root, i);
            (void)snprintf(violation, sizeof(violation),
                           "check_capability_closure: VIOLATION — undeclared reach: "
                           "%s uses %s\n  with no module row\n",
                           rows[i].source, rows[i].capability);
            ASSERT(fox_write(log, violation));
            (void)snprintf(tip, sizeof(tip), "c%zu", i);
            (void)snprintf(ts, sizeof(ts), "2026-10-22T1%zu:00:00Z", i);
            fox_frow_log(text, sizeof(text), ts, tip,
                         "FAIL check-capability-closure [detail truncated]", log);
        }
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 2);
        ASSERT_STR_EQ(v.note,
                      "capability:engine/composition/src/boot.c:CAP_CLOCK "
                      "failed in 2 rows");
        PASS();
    }
    TEST("objectives: capability evidence beyond the 1 MiB bound is ignored") {
        char log[1024];
        (void)snprintf(log, sizeof(log), "%s/capability-bound.log", root);
        ASSERT(fox_capability_log(log, 1024 * 1024 - 1, false,
                                  "engine/composition/src/boot.c", "CAP_CLOCK"));
        text[0] = '\0';
        fox_frow_log(text, sizeof(text), "2026-10-22T10:00:00Z", "bound",
                     "FAIL check-capability-closure [detail truncated]", log);
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 1);
        ASSERT_STR_EQ(v.note, "check-capability-closure failed in 1 row");
        PASS();
    }
    TEST("objectives: capability evidence with an embedded NUL is ignored") {
        char log[1024];
        (void)snprintf(log, sizeof(log), "%s/capability-nul.log", root);
        ASSERT(fox_capability_log(log, 0, true, "engine/composition/src/boot.c",
                                  "CAP_CLOCK"));
        text[0] = '\0';
        fox_frow_log(text, sizeof(text), "2026-10-22T10:00:00Z", "nul",
                     "FAIL check-capability-closure [detail truncated]", log);
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 1);
        ASSERT_STR_EQ(v.note, "check-capability-closure failed in 1 row");
        PASS();
    }
    TEST("objectives: absent or unrecognized capability evidence falls back") {
        char log[1024];
        text[0] = '\0';
        fox_frow_log(text, sizeof(text), "2026-10-22T10:00:00Z", "missing",
                     "FAIL check-capability-closure [detail truncated]",
                     "/nonexistent/fox/capability.log");
        (void)snprintf(log, sizeof(log), "%s/capability-other.log", root);
        ASSERT(fox_write(log, "check-capability-closure: unrelated failure\n"));
        fox_frow_log(text, sizeof(text), "2026-10-22T10:10:00Z", "other",
                     "FAIL check-capability-closure [detail truncated]", log);
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 2);
        ASSERT_STR_EQ(v.note, "check-capability-closure failed in 2 rows");
        PASS();
    }
    TEST("objectives: an oversized capability key falls back without truncation") {
        char log[1024], source[301];
        memset(source, 's', sizeof(source) - 1);
        source[sizeof(source) - 1] = '\0';
        (void)snprintf(log, sizeof(log), "%s/capability-long.log", root);
        ASSERT(fox_capability_log(log, 0, false, source, "CAP_CLOCK"));
        text[0] = '\0';
        fox_frow_log(text, sizeof(text), "2026-10-22T10:00:00Z", "long",
                     "FAIL check-capability-closure [detail truncated]", log);
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 1);
        ASSERT_STR_EQ(v.note, "check-capability-closure failed in 1 row");
        PASS();
    }
    TEST("objectives: failures older than 24 h before the newest outcome "
         "are not counted") {
        text[0] = '\0';
        fox_frow(text, sizeof(text), "failed", "2026-10-20T08:00:00Z", "o1", "test", FOX_TF);
        fox_frow(text, sizeof(text), "failed", "2026-10-21T07:59:59Z", "o2", "test", FOX_TF);
        fox_frow(text, sizeof(text), "failed", "2026-10-21T08:00:00Z", "o3", "test", FOX_TF);
        fox_frow(text, sizeof(text), "landed", "2026-10-22T08:00:00Z", "n1", "", "");
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 1); /* only o3: exactly 24 h back is in the window */
        PASS();
    }
    TEST("objectives: landed, cancelled, conflict and fenced rows are ignored; "
         "no failed row is 0 and met") {
        struct fox_call c;
        text[0] = '\0';
        fox_frow(text, sizeof(text), "landed", "2026-10-22T08:00:00Z", "a", "test", FOX_TF);
        fox_frow(text, sizeof(text), "cancelled", "2026-10-22T08:00:00Z", "b", "test", FOX_TF);
        fox_frow(text, sizeof(text), "conflict", "2026-10-22T08:00:00Z", "c", "rebase", "x");
        fox_frow(text, sizeof(text), "conflict", "2026-10-22T08:10:00Z", "d", "rebase", "x");
        fox_frow(text, sizeof(text), "fenced", "2026-10-22T08:20:00Z", "e", "test", FOX_TF);
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 0);
        ASSERT_STR_EQ(v.note, "");
        fox_begin(&c);
        fox_set(&c, "outcomes", path);
        ASSERT(fox_run(&c));
        const struct json_value *row = fox_row(&c, "land_failure_repeats");
        ASSERT(row != NULL);
        ASSERT_STR_EQ(fox_row_str(row, "status"), "met");
        ASSERT_STR_EQ(fox_row_str(row, "note"), "");
        fox_end(&c);
        ASSERT(fox_write(path, ""));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 0);
        PASS();
    }
    TEST("objectives: a malformed line is unmeasured with the reason, never "
         "a count") {
        text[0] = '\0';
        fox_frow(text, sizeof(text), "failed", "2026-10-22T08:00:00Z", "m1", "test", FOX_TF);
        (void)strcat(text, "{not json\n");
        fox_frow(text, sizeof(text), "failed", "2026-10-22T09:00:00Z", "m2", "test", FOX_TF);
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "incomplete ledger") != NULL);
        o.outcomes = "/nonexistent/fox/outcomes.jsonl";
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT(!v.measured);
        o.outcomes = path;
        PASS();
    }
    TEST("objectives: one failure re-proved alone on the same tip counts "
         "once") {
        text[0] = '\0';
        fox_frow(text, sizeof(text), "failed", "2026-10-22T08:00:00Z", "same", "test", FOX_TF);
        fox_frow(text, sizeof(text), "failed", "2026-10-22T08:20:00Z", "same", "test", FOX_TF);
        fox_frow(text, sizeof(text), "failed", "2026-10-22T08:40:00Z", "same", "test", FOX_TF);
        fox_frow(text, sizeof(text), "failed", "2026-10-22T09:00:00Z", "other", "test", FOX_TF);
        ASSERT(fox_write(path, text));
        v = zcl_objectives_measure(&o, "land_failure_repeats");
        ASSERT_EQ(v.value, 2);
        PASS();
    }
    TEST("objectives: the note reaches the text table, next and the screen") {
        struct json_value rows, row, next;
        char out[4096];
        json_init(&rows);
        json_set_array(&rows);
        json_init(&row);
        json_set_object(&row);
        ASSERT(json_push_kv_str(&row, "id", "land_failure_repeats"));
        ASSERT(json_push_kv_str(&row, "class", "lab"));
        ASSERT(json_push_kv_str(&row, "direction", "min"));
        ASSERT(json_push_kv_int(&row, "target", 1));
        ASSERT(json_push_kv_str(&row, "unit", "count"));
        ASSERT(json_push_kv_str(&row, "why", "w"));
        ASSERT(json_push_kv_bool(&row, "measured", true));
        ASSERT(json_push_kv_int(&row, "value", 3));
        ASSERT(json_push_kv_str(&row, "note", "test_build_fabric failed in 3 rows"));
        ASSERT(json_push_kv_str(&row, "status", "unmet"));
        ASSERT(json_push_back(&rows, &row));
        json_free(&row);
        (void)zcl_objectives_render_text(&rows, out, sizeof(out));
        ASSERT(strstr(out, "test_build_fabric failed in 3 rows") != NULL);
        (void)zcl_objectives_render_screen(&rows, out, sizeof(out));
        ASSERT(strstr(out, "[test_build_fabric failed in 3 rows]") != NULL);
        json_init(&next);
        ASSERT(zcl_objectives_next(&rows, &next));
        ASSERT_STR_EQ(fox_row_str(&next, "note"), "test_build_fabric failed in 3 rows");
        json_free(&next);
        json_free(&rows);
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

/* A quiet day must not turn commit volume into recommended work. */
static bool fox_quiet_day(const char *root, const char *repo)
{
    char outcomes[1024];
    (void)snprintf(outcomes, sizeof(outcomes), "%s/quiet-outcomes.jsonl", root);
    if (!fox_write(outcomes, "{\"state\":\"landed\",\"ts\":\"2020-01-01T00:00:00Z\"}\n")) return false;
    struct zcl_objectives_options options = {.repo = repo, .outcomes = outcomes, .now = FOX_NOW};
    struct zcl_objective_value commits = zcl_objectives_measure(&options, "commits_landed_today");
    struct zcl_objective_value landed = zcl_objectives_measure(&options, "landed_rows_today");
    struct fox_call c; fox_begin(&c);
    fox_set(&c, "repo", repo); fox_set(&c, "outcomes", outcomes);
    fox_set(&c, "attempts_dir", "/nonexistent/z23-fox/attempts");
    fox_set(&c, "lintc_dir", "/nonexistent/z23-fox/lintc");
    fox_set(&c, "baseline", "/nonexistent/z23-fox/baseline");
    bool ok = commits.measured && commits.value == 0 && landed.measured && landed.value == 0 &&
        fox_run(&c) && !fox_row(&c, "commits_landed_today") && !fox_row(&c, "landed_rows_today") &&
        fox_row(&c, "tokens_per_landed_commit") && fox_row(&c, "land_success_rate_7d") &&
        fox_row(&c, "node_rss_mb") &&
        strcmp(fox_row_str(json_get(&c.reply.data, "next"), "id"), "commits_landed_today") &&
        strcmp(fox_row_str(json_get(&c.reply.data, "next"), "id"), "landed_rows_today");
    fox_end(&c); return ok;
}

static int fox_case_git(void)
{
    int failures = 0;
    char root[512], repo[1024];
    struct zcl_objectives_options o = {0};
    struct zcl_objective_value v;
    const char *dirs[] = {"core", "engine", "contexts", "apps", "docs", "tools"};
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "git");
    (void)snprintf(repo, sizeof(repo), "%s/repo", root);
    o.repo = repo;
    o.now = FOX_NOW;
    TEST("objectives: the git readers count dated commits on origin/main, "
         "not HEAD, and fall back to HEAD only without it") {
        ASSERT(fox_mkdir(repo));
        ASSERT_EQ(fox_git(repo, "init", "-q", NULL, NULL), 0);
        for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
            char d[1100];
            (void)snprintf(d, sizeof(d), "%s/%s", repo, dirs[i]);
            ASSERT(fox_mkdir(d));
        }
        ASSERT(fox_commit(repo, "docs/x.md", FOX_NOW - 12 * FOX_DAY, 1));
        ASSERT(fox_quiet_day(root, repo));
        ASSERT(fox_commit(repo, "docs/API_REFERENCE.md", FOX_NOW - 9 * FOX_DAY, 2));
        ASSERT(fox_commit(repo, "core/a.c", FOX_NOW - 6 * FOX_DAY, 3));
        ASSERT(fox_commit(repo, "tools/t.c", FOX_NOW - 5 * FOX_DAY, 4));
        ASSERT(fox_commit(repo, "docs/CAPABILITY_INVENTORY.jsonl", FOX_NOW - 3 * FOX_DAY, 5));
        ASSERT(fox_commit(repo, "engine/b.c", FOX_NOW - 2 * FOX_DAY, 6));
        ASSERT(fox_commit(repo, "contexts/c.c", FOX_NOW - 3600, 7));
        ASSERT(fox_commit(repo, "docs/API_REFERENCE.md", FOX_NOW - 3500, 8));
        ASSERT_EQ(fox_git(repo, "update-ref", "refs/remotes/origin/main", "HEAD", NULL), 0);
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(!v.measured); /* origin has no lint tree; do not invent zero */
        /* One commit that exists only on HEAD, after origin/main. */
        ASSERT(fox_commit(repo, "apps/d.c", FOX_NOW - 1800, 9));

        v = zcl_objectives_measure(&o, "commits_landed_today");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 2); /* commits 7 and 8; HEAD's commit 9 is not on origin/main */
        v = zcl_objectives_measure(&o, "product_commit_share_7d");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 50); /* 3 of the 6 commits since day -7 touch a product dir */
        v = zcl_objectives_measure(&o, "generated_churn_10d");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 3); /* commits 2, 5 and 8 */

        ASSERT_EQ(fox_git(repo, "update-ref", "-d", "refs/remotes/origin/main", NULL), 0);
        v = zcl_objectives_measure(&o, "commits_landed_today");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 3); /* HEAD fallback sees commit 9 too */
        PASS();
    }
    TEST("objectives: the lint and baseline inputs are read from origin/main, "
         "and the working tree answers only when origin/main does not resolve") {
        char tree[1024], lint[1100], lintc[1200], path[1400];
        (void)snprintf(tree, sizeof(tree), "%s/tree", root);
        ASSERT(fox_mkdir(tree));
        ASSERT_EQ(fox_git(tree, "init", "-q", NULL, NULL), 0);
        (void)snprintf(lint, sizeof(lint), "%s/tools/lint", tree);
        (void)snprintf(lintc, sizeof(lintc), "%s/tools/lint/lintc", tree);
        (void)snprintf(path, sizeof(path), "%s/tools", tree);
        ASSERT(fox_mkdir(path));
        ASSERT(fox_mkdir(lint));
        ASSERT(fox_mkdir(lintc));
        /* origin/main holds three pins, four banned-str calls, and one family
         * over the 1500-line ceiling (big.c) beside a small one. */
        (void)snprintf(path, sizeof(path), "%s/cyclomatic_complexity_baseline.txt", lint);
        ASSERT(fox_write(path, "a/one.c:f1:16\na/two.c:f2:20\na/three.c:f3:17\n"));
        (void)snprintf(path, sizeof(path), "%s/hardening_ratchet_baseline.txt", lint);
        ASSERT(fox_write(path, "banned-str a/one.c 4\n"));
        (void)snprintf(path, sizeof(path), "%s/big.c", lintc);
        ASSERT(fox_write_n_lines(path, 1501));
        (void)snprintf(path, sizeof(path), "%s/small.c", lintc);
        ASSERT(fox_write_n_lines(path, 10));
        /* Exceed the old 16 KiB listing without spawning hundreds of blob
         * reads, and require NUL framing for an unusual tracked filename. */
        for (int i = 0; i < 400; i++) {
            (void)snprintf(path, sizeof(path), "%s/fixture-%04d-long-non-c-entry-name.txt", lintc, i);
            ASSERT(fox_write(path, "fixture\n"));
        }
        (void)snprintf(path, sizeof(path), "%s/odd\nfamily.c", lintc);
        ASSERT(fox_write_n_lines(path, 1501));
        /* More than one batch, including duplicate object IDs and an empty
         * blob. Each duplicate is still a separate family. */
        for (int i = 0; i < 70; i++) {
            (void)snprintf(path, sizeof(path), "%s/duplicate-%02d.c", lintc, i);
            ASSERT(fox_write_n_lines(path, 1501));
        }
        (void)snprintf(path, sizeof(path), "%s/empty.c", lintc);
        ASSERT(fox_write(path, ""));
        ASSERT_EQ(fox_git(tree, "add", "-A", NULL, NULL), 0);
        ASSERT_EQ(fox_git(tree, "commit", "-q", "-m", "origin"), 0);
        ASSERT_EQ(fox_git(tree, "update-ref", "refs/remotes/origin/main", "HEAD", NULL), 0);
        /* The working tree differs and is never committed: seven pins, nine
         * banned-str calls, and a second family over the ceiling (small.c). */
        (void)snprintf(path, sizeof(path), "%s/cyclomatic_complexity_baseline.txt", lint);
        ASSERT(fox_write(path, "a/one.c:f1:16\na/two.c:f2:20\na/three.c:f3:17\n"
                               "a/four.c:f4:31\na/five.c:f5:18\na/six.c:f6:15\n"
                               "a/seven.c:main:74\n"));
        (void)snprintf(path, sizeof(path), "%s/hardening_ratchet_baseline.txt", lint);
        ASSERT(fox_write(path, "banned-str a/one.c 9\n"));
        (void)snprintf(path, sizeof(path), "%s/small.c", lintc);
        ASSERT(fox_write_n_lines(path, 1501));
        o.repo = tree;
        v = zcl_objectives_measure(&o, "functions_over_complexity_cap");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 3); /* origin/main's pins, not the working tree's seven */
        ASSERT_STR_EQ(v.note, ZCL_OBJECTIVES_NOTE_ORIGIN);
        v = zcl_objectives_measure(&o, "baseline_hardening_banned_str");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 4); /* origin/main's count, not the working tree's nine */
        ASSERT_STR_EQ(v.note, ZCL_OBJECTIVES_NOTE_ORIGIN);
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 72); /* big, newline-named, and 70 duplicate blobs */
        ASSERT_STR_EQ(v.note, ZCL_OBJECTIVES_NOTE_ORIGIN);
        char pinned[65];
        ASSERT(zcl_objectives_checkout_revision(tree, pinned));
        ASSERT(pinned[0]);
        ASSERT_EQ(fox_git(tree, "add", "-A", NULL, NULL), 0);
        ASSERT_EQ(fox_git(tree, "commit", "-q", "-m", "moved"), 0);
        ASSERT_EQ(fox_git(tree, "update-ref", "refs/remotes/origin/main", "HEAD", NULL), 0);
        /* Origin now counts 73; the captured revision and worktree count 72. */
        (void)snprintf(path, sizeof(path), "%s/small.c", lintc);
        ASSERT(fox_write_n_lines(path, 10));
        o.checkout_revision = pinned;
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(v.measured); ASSERT_EQ(v.value, 72);
        ASSERT_STR_EQ(v.note, ZCL_OBJECTIVES_NOTE_ORIGIN);
        o.checkout_revision = "";
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(v.measured); ASSERT_EQ(v.value, 72);
        ASSERT_STR_EQ(v.note, ZCL_OBJECTIVES_NOTE_WORKTREE);
        o.checkout_revision = "HEAD:tools/lint/lintc/small.c";
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(!v.measured);
        o.checkout_revision = "HEAD^{tree}";
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(!v.measured);
        o.lintc_dir = lintc;
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(v.measured); ASSERT_EQ(v.value, 72);
        o.lintc_dir = NULL;
        o.checkout_revision = NULL;
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(v.measured); ASSERT_EQ(v.value, 73);
        ASSERT(fox_write_n_lines(path, 1501));
        /* With no origin/main the working tree answers, labelled as such. */
        ASSERT_EQ(fox_git(tree, "update-ref", "-d", "refs/remotes/origin/main", NULL), 0);
        v = zcl_objectives_measure(&o, "functions_over_complexity_cap");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 7);
        ASSERT_STR_EQ(v.note, ZCL_OBJECTIVES_NOTE_WORKTREE);
        v = zcl_objectives_measure(&o, "baseline_hardening_banned_str");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 9);
        ASSERT_STR_EQ(v.note, ZCL_OBJECTIVES_NOTE_WORKTREE);
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 73);
        ASSERT_STR_EQ(v.note, ZCL_OBJECTIVES_NOTE_WORKTREE);
        o.repo = repo;
        PASS();
    }
    TEST("objectives: batched lint blobs preserve boundaries and reject invalid inputs") {
        char tree[1024], path[1400], lintc[1200];
        (void)snprintf(tree, sizeof(tree), "%s/batch-tree", root);
        ASSERT(fox_mkdir(tree));
        ASSERT_EQ(fox_git(tree, "init", "-q", NULL, NULL), 0);
        (void)snprintf(path, sizeof(path), "%s/tools", tree); ASSERT(fox_mkdir(path));
        (void)snprintf(path, sizeof(path), "%s/tools/lint", tree); ASSERT(fox_mkdir(path));
        (void)snprintf(lintc, sizeof(lintc), "%s/tools/lint/lintc", tree); ASSERT(fox_mkdir(lintc));
        (void)snprintf(path, sizeof(path), "%s/empty.c", lintc); ASSERT(fox_write(path, ""));
        ASSERT_EQ(fox_git(tree, "add", "-A", NULL, NULL), 0);
        ASSERT_EQ(fox_git(tree, "commit", "-q", "-m", "empty"), 0);
        ASSERT_EQ(fox_git(tree, "update-ref", "refs/remotes/origin/main", "HEAD", NULL), 0);
        o.repo = tree;
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(v.measured); ASSERT_EQ(v.value, 0);

        (void)snprintf(path, sizeof(path), "%s/binary.c", lintc);
        FILE *fp = fopen(path, "wb"); ASSERT(fp != NULL);
        for (int i = 0; i < 1500; i++) ASSERT_EQ(fwrite("x\n", 1, 2, fp), 2);
        const char tail[] = {'x', '\0', 'y'};
        ASSERT_EQ(fwrite(tail, 1, sizeof(tail), fp), sizeof(tail));
        ASSERT_EQ(fclose(fp), 0);
        (void)snprintf(path, sizeof(path), "%s/link.c", lintc);
        ASSERT_EQ(symlink("binary.c", path), 0);
        ASSERT_EQ(fox_git(tree, "add", "-A", NULL, NULL), 0);
        ASSERT_EQ(fox_git(tree, "commit", "-q", "-m", "binary"), 0);
        ASSERT_EQ(fox_git(tree, "update-ref", "refs/remotes/origin/main", "HEAD", NULL), 0);
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(v.measured); ASSERT_EQ(v.value, 1);

        char block[1024]; memset(block, 'x', sizeof(block));
        for (int i = 0; i < 2; i++) {
            (void)snprintf(path, sizeof(path), "%s/cap-%d.c", lintc, i);
            fp = fopen(path, "wb"); ASSERT(fp != NULL);
            for (int j = 0; j < 1024; j++)
                ASSERT_EQ(fwrite(block, 1, sizeof(block), fp), sizeof(block));
            ASSERT_EQ(fclose(fp), 0);
        }
        ASSERT_EQ(fox_git(tree, "add", "-A", NULL, NULL), 0);
        ASSERT_EQ(fox_git(tree, "commit", "-q", "-m", "exact-cap"), 0);
        ASSERT_EQ(fox_git(tree, "update-ref", "refs/remotes/origin/main", "HEAD", NULL), 0);
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling");
        ASSERT(v.measured); ASSERT_EQ(v.value, 1);

        (void)snprintf(path, sizeof(path), "%s/nonblob.c", lintc); ASSERT(fox_mkdir(path));
        (void)snprintf(path, sizeof(path), "%s/nonblob.c/child", lintc); ASSERT(fox_write(path, "x"));
        ASSERT_EQ(fox_git(tree, "add", "-A", NULL, NULL), 0);
        ASSERT_EQ(fox_git(tree, "commit", "-q", "-m", "tree"), 0);
        ASSERT_EQ(fox_git(tree, "update-ref", "refs/remotes/origin/main", "HEAD", NULL), 0);
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling"); ASSERT(!v.measured);
        ASSERT_EQ(fox_git(tree, "rm", "-qr", "tools/lint/lintc/nonblob.c", NULL), 0);

        (void)snprintf(path, sizeof(path), "%s/oversize.c", lintc);
        fp = fopen(path, "wb"); ASSERT(fp != NULL);
        for (int i = 0; i < 1024 * 1024 + 1; i++) ASSERT(fputc('x', fp) != EOF);
        ASSERT_EQ(fclose(fp), 0);
        ASSERT_EQ(fox_git(tree, "add", "-A", NULL, NULL), 0);
        ASSERT_EQ(fox_git(tree, "commit", "-q", "-m", "oversize"), 0);
        ASSERT_EQ(fox_git(tree, "update-ref", "refs/remotes/origin/main", "HEAD", NULL), 0);
        v = zcl_objectives_measure(&o, "lint_families_over_ceiling"); ASSERT(!v.measured);
        o.repo = repo;
        PASS();
    }
    TEST("objectives: the git readers are unmeasured outside a repository "
         "and when the window holds no commit") {
        char plain[1024];
        (void)setenv("GIT_CEILING_DIRECTORIES", root, 1);
        (void)snprintf(plain, sizeof(plain), "%s/plain", root);
        ASSERT(fox_mkdir(plain));
        o.repo = plain;
        v = zcl_objectives_measure(&o, "commits_landed_today");
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "git log failed") != NULL);
        v = zcl_objectives_measure(&o, "product_commit_share_7d");
        ASSERT(!v.measured);
        o.repo = repo;
        o.now = FOX_NOW + 400 * FOX_DAY;
        v = zcl_objectives_measure(&o, "product_commit_share_7d");
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "no origin/main commit") != NULL);
        v = zcl_objectives_measure(&o, "generated_churn_10d");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, 0);
        (void)unsetenv("GIT_CEILING_DIRECTORIES");
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

static void fox_screen_row(struct json_value *rows, const char *id,
                           const char *direction, int64_t target,
                           bool measured, int64_t value, const char *status,
                           const char *unit, const char *why)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_str(&row, "id", id);
    (void)json_push_kv_str(&row, "direction", direction);
    (void)json_push_kv_int(&row, "target", target);
    (void)json_push_kv_str(&row, "unit", unit);
    (void)json_push_kv_str(&row, "why", why);
    (void)json_push_kv_bool(&row, "measured", measured);
    if (measured)
        (void)json_push_kv_int(&row, "value", value);
    (void)json_push_kv_str(&row, "status", status);
    (void)json_push_back(rows, &row);
    json_free(&row);
}

static int fox_case_screen(void)
{
    int failures = 0;
    struct json_value rows;
    char screen[2048], want[2048];
    json_init(&rows);
    json_set_array(&rows);
    TEST("objectives: the report card draws a 20-cell bar toward each "
         "target, in the row's own direction, in ASCII, with a summary") {
        fox_screen_row(&rows, "alpha_max", "max", 12, true, 6, "unmet", "n",
                       "half of the target");
        fox_screen_row(&rows, "beta_min", "min", 600, true, 1200, "unmet", "s",
                       "twice the \xc3\xa9 budget");
        fox_screen_row(&rows, "gamma_zero", "min", 0, true, 0, "met", "n", "x");
        fox_screen_row(&rows, "delta_gap", "max", 900, false, 0,
                       "unmeasured(bad \xc3\xa9 x)", "n", "never measured");
        fox_screen_row(&rows, "eps_over", "max", 12, true, 15, "met", "n", "x");
        (void)zcl_objectives_render_screen(&rows, screen, sizeof(screen));
        (void)snprintf(want, sizeof(want),
            "%-30s [##########----------] 6/12 UNMET\n"
            "%-30s [##########----------] 1200/600 UNMET\n"
            "%-30s [####################] 0/0 met\n"
            "%-30s [????????????????????] -/900 unmeasured(bad ?? x)\n"
            "%-30s [####################] 15/12 met\n"
            "lab: met 2 of 5, unmeasured 1\n"
            "next: beta_min  1200 vs 600 s - twice the ?? budget\n",
            "alpha_max", "beta_min", "gamma_zero", "delta_gap", "eps_over");
        ASSERT_STR_EQ(screen, want);
        PASS();
    }
_test_next:;
    json_free(&rows);
    return failures;
}

/* A row for the next-target cases; the status follows from value and target
 * (equal to target is met), so each case states only the numbers. */
static void fox_next_row(struct json_value *rows, const char *id,
                         const char *direction, int64_t target, bool measured,
                         int64_t value, const char *unit, const char *why)
{
    bool is_max = strcmp(direction, "max") == 0;
    bool met = is_max ? value >= target : value <= target;
    fox_screen_row(rows, id, direction, target, measured, value,
                   !measured ? "unmeasured(no data)" : met ? "met" : "unmet",
                   unit, why);
}

/* Marks the row `id` as a product objective, the way the command's rows
 * carry the catalog's class. A row with no class reads as lab. */
static void fox_mark_product(struct json_value *rows, const char *id)
{
    for (size_t i = 0; i < rows->num_children; i++) {
        struct json_value *row = &rows->children[i];
        if (strcmp(json_get_str(json_get(row, "id")), id) == 0)
            (void)json_push_kv_str(row, "class", "product");
    }
}

/* The reply's gap in thousandths, from the rounded real. */
static int64_t fox_gap_milli(const struct json_value *next)
{
    const struct json_value *gap = json_get(next, "gap");
    if (!gap || gap->type != JSON_REAL)
        return -12345;
    return (int64_t)(json_get_real(gap) * 1000.0 + 0.5);
}

/* Asserts that `rows` picks `id` with this gap; the macro keeps the failing
 * line in the report. */
#define FOX_ASSERT_NEXT(rows, next, want_id, want_milli)                      \
    do {                                                                      \
        ASSERT(zcl_objectives_next((rows), (next)));                          \
        ASSERT_EQ((next)->type, JSON_OBJ);                                    \
        ASSERT_STR_EQ(fox_row_str((next), "id"), (want_id));                  \
        ASSERT_EQ(fox_gap_milli(next), (int64_t)(want_milli));                \
    } while (0)

/* Writes <dir>/boot_status.json for a boot that started at 1000 and was last
 * updated `elapsed` seconds later, standing at `stage`. */
static bool fox_boot_beacon(const char *dir, enum boot_stage stage,
                            int64_t elapsed)
{
    struct boot_status_snapshot s;
    char buf[1024], path[700];
    bool rb = false, sv = false;
    memset(&s, 0, sizeof(s));
    (void)snprintf(s.phase, sizeof(s.phase), "%s",
                   boot_status_phase_for_stage((int)stage, &rb, &sv));
    (void)snprintf(s.stage, sizeof(s.stage), "%s", boot_stage_name(stage));
    s.stage_ordinal = (int32_t)stage;
    s.height = 100;
    s.rpc_bound = rb;
    s.serving = sv;
    s.started_unix = 1000;
    s.updated_unix = 1000 + elapsed;
    s.elapsed_s = elapsed;
    if (boot_status_write_json(&s, buf, sizeof(buf)) == 0)
        return false;
    (void)snprintf(path, sizeof(path), "%s/boot_status.json", dir);
    return fox_write(path, buf);
}

static struct zcl_objective_value fox_measure(const char *brief,
                                              const char *datadir,
                                              const char *id)
{
    struct zcl_objectives_options o = {0};
    o.brief = brief;
    o.datadir = datadir;
    return zcl_objectives_measure(&o, id);
}

static bool fox_boot_source_attribution(const char *path, const char *datadir)
{
    if (!fox_write(path, "{\"schema\":\"zcl.boot_status.v1\",\"phase\":\"serving\",\"stage\":\"ready\",\"stage_ordinal\":9,\"height\":100,\"rpc_bound\":true,\"serving\":true,\"started_unix\":1000,\"updated_unix\":1137,\"elapsed_s\":137,\"source_id_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}")) return false;
    struct zcl_objective_value v = fox_measure(FOX_NO_BRIEF, datadir, "node_warm_restart_s");
    return v.measured && v.value == 137 && strstr(v.note, "started_unix=1000") &&
           strstr(v.note, "updated_unix=1137") &&
           strstr(v.note, "source_id_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
}

static bool fox_boot_interval_command(const char *datadir, const char *path)
{
    static const char beacon[] =
        "{\"schema\":\"zcl.boot_status.v1\",\"phase\":\"serving\",\"stage\":\"ready\","
        "\"stage_ordinal\":9,\"height\":100,\"rpc_bound\":true,\"serving\":true,"
        "\"started_unix\":1000,\"updated_unix\":1138,\"elapsed_s\":138,"
        "\"source_id_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
        "\"stages\":[{\"stage\":0,\"ms\":2},{\"stage\":3,\"ms\":67588},{\"stage\":9,\"ms\":70000}]}";
    if (!fox_write(path, beacon) || setenv("ZCL_LAND_OBJECTIVES_DATADIR", datadir, 1) != 0)
        return false;
    struct fox_call c;
    fox_begin(&c);
    bool ok = fox_run(&c);
    const struct json_value *row = fox_row(&c, "node_warm_restart_s");
    const char *note = fox_row_str(row, "note");
    ok = ok && row && strstr(note, "slowest completed interval to db_open: 67588 ms") &&
         strstr(note, "started_unix=1000") && strstr(note, "updated_unix=1138") &&
         strstr(note, "source_id_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    fox_end(&c);
    (void)setenv("ZCL_LAND_OBJECTIVES_DATADIR", FOX_NO_DATADIR, 1);
    return ok;
}

static int fox_case_next(void)
{
    int failures = 0;
    struct json_value rows, next;
    char screen[4096];
    json_init(&rows);
    json_init(&next);
    TEST("objectives: next is the unmet row with the largest gap, in either "
         "catalog order, and carries that row's fields") {
        json_set_array(&rows);
        fox_next_row(&rows, "small_gap", "min", 100, true, 150, "s", "half over");
        fox_next_row(&rows, "big_gap", "min", 100, true, 300, "s", "triple");
        FOX_ASSERT_NEXT(&rows, &next, "big_gap", 2000);
        ASSERT_EQ(fox_row_int(&next, "value"), (int64_t)300);
        ASSERT_EQ(fox_row_int(&next, "target"), (int64_t)100);
        ASSERT_STR_EQ(fox_row_str(&next, "direction"), "min");
        ASSERT_STR_EQ(fox_row_str(&next, "unit"), "s");
        ASSERT_STR_EQ(fox_row_str(&next, "why"), "triple");
        (void)zcl_objectives_render_screen(&rows, screen, sizeof(screen));
        ASSERT(strstr(screen, "\nnext: big_gap  300 vs 100 s - triple\n") != NULL);

        json_set_array(&rows);
        fox_next_row(&rows, "big_gap", "min", 100, true, 300, "s", "triple");
        fox_next_row(&rows, "small_gap", "min", 100, true, 150, "s", "half over");
        FOX_ASSERT_NEXT(&rows, &next, "big_gap", 2000);
        PASS();
    }
    TEST("objectives: next computes the gap in each row's own direction, "
         "against max(|target|, 1)") {
        json_set_array(&rows); /* a max row 80% short beats a min row 50% over */
        fox_next_row(&rows, "min_row", "min", 10, true, 15, "n", "min");
        fox_next_row(&rows, "max_row", "max", 10, true, 2, "n", "max");
        FOX_ASSERT_NEXT(&rows, &next, "max_row", 800);
        ASSERT_STR_EQ(fox_row_str(&next, "direction"), "max");

        json_set_array(&rows); /* a min row 200% over beats a max row 10% short */
        fox_next_row(&rows, "max_row", "max", 10, true, 9, "n", "max");
        fox_next_row(&rows, "min_row", "min", 10, true, 30, "n", "min");
        FOX_ASSERT_NEXT(&rows, &next, "min_row", 2000);

        json_set_array(&rows); /* a zero target divides by 1, not by 0 */
        fox_next_row(&rows, "big_target", "min", 1000, true, 2500, "n", "x");
        fox_next_row(&rows, "zero_target", "min", 0, true, 3, "n", "x");
        FOX_ASSERT_NEXT(&rows, &next, "zero_target", 3000);

        json_set_array(&rows); /* a negative target divides by its magnitude */
        fox_next_row(&rows, "pos_min", "min", 100, true, 130, "n", "x");
        fox_next_row(&rows, "neg_max", "max", -50, true, -80, "n", "x");
        FOX_ASSERT_NEXT(&rows, &next, "neg_max", 600);

        json_set_array(&rows); /* one third rounds to three decimals */
        fox_next_row(&rows, "third", "min", 3, true, 4, "n", "x");
        FOX_ASSERT_NEXT(&rows, &next, "third", 333);
        PASS();
    }
    TEST("objectives: equal gaps go to the earlier catalog row") {
        json_set_array(&rows);
        fox_next_row(&rows, "tie_min", "min", 100, true, 200, "n", "x");
        fox_next_row(&rows, "tie_max", "max", 200, true, 0, "n", "x");
        FOX_ASSERT_NEXT(&rows, &next, "tie_min", 1000);
        json_set_array(&rows);
        fox_next_row(&rows, "tie_max", "max", 200, true, 0, "n", "x");
        fox_next_row(&rows, "tie_min", "min", 100, true, 200, "n", "x");
        FOX_ASSERT_NEXT(&rows, &next, "tie_max", 1000);
        PASS();
    }
    TEST("objectives: when every measured row is met, next is null and the "
         "screen says so") {
        json_set_array(&rows);
        fox_next_row(&rows, "at_target", "min", 100, true, 100, "s", "x");
        fox_next_row(&rows, "far_past", "max", 10, true, 99, "n", "x");
        fox_next_row(&rows, "ghost", "max", 1000000, false, 0, "n", "x");
        ASSERT(zcl_objectives_next(&rows, &next));
        ASSERT_EQ(next.type, JSON_NULL);
        (void)zcl_objectives_render_screen(&rows, screen, sizeof(screen));
        ASSERT(strstr(screen, "lab: met 2 of 3, unmeasured 1\n"
                              "next: none - every measured objective is met\n") != NULL);
        PASS();
    }
    TEST("objectives: an unmeasured row is never the next target, whatever "
         "its target, and with nothing measured next is null") {
        json_set_array(&rows);
        fox_next_row(&rows, "ghost_a", "max", 1000000, false, 0, "n", "x");
        fox_next_row(&rows, "real_unmet", "min", 100, true, 101, "n", "x");
        fox_next_row(&rows, "ghost_b", "min", 0, false, 0, "n", "x");
        FOX_ASSERT_NEXT(&rows, &next, "real_unmet", 10);

        json_set_array(&rows);
        fox_next_row(&rows, "ghost_a", "max", 1000000, false, 0, "n", "x");
        fox_next_row(&rows, "ghost_b", "min", 0, false, 0, "n", "x");
        ASSERT(zcl_objectives_next(&rows, &next));
        ASSERT_EQ(next.type, JSON_NULL);
        (void)zcl_objectives_render_screen(&rows, screen, sizeof(screen));
        ASSERT(strstr(screen, "next: none - no objective is measured yet\n") != NULL);
        PASS();
    }
    TEST("objectives: next prefers an unmet product row over a larger lab "
         "gap, and the screen closes on the same row") {
        json_set_array(&rows);
        fox_next_row(&rows, "lab_huge", "min", 100, true, 900, "s", "lab");
        fox_next_row(&rows, "prod_small", "min", 100, true, 120, "s", "prod");
        fox_mark_product(&rows, "prod_small");
        FOX_ASSERT_NEXT(&rows, &next, "prod_small", 200);
        ASSERT_STR_EQ(fox_row_str(&next, "class"), "product");
        (void)zcl_objectives_render_screen(&rows, screen, sizeof(screen));
        ASSERT(strstr(screen, "\nnext: prod_small  120 vs 100 s - prod\n") !=
               NULL);

        /* Catalog order does not matter: the product row may come first. */
        json_set_array(&rows);
        fox_next_row(&rows, "prod_small", "min", 100, true, 120, "s", "prod");
        fox_mark_product(&rows, "prod_small");
        fox_next_row(&rows, "lab_huge", "min", 100, true, 900, "s", "lab");
        FOX_ASSERT_NEXT(&rows, &next, "prod_small", 200);

        /* Among product rows the largest gap wins; ties go to the earlier. */
        json_set_array(&rows);
        fox_next_row(&rows, "lab_huge", "min", 100, true, 900, "s", "lab");
        fox_next_row(&rows, "prod_a", "max", 10, true, 5, "n", "a");
        fox_mark_product(&rows, "prod_a");
        fox_next_row(&rows, "prod_b", "min", 10, true, 30, "n", "b");
        fox_mark_product(&rows, "prod_b");
        FOX_ASSERT_NEXT(&rows, &next, "prod_b", 2000);
        PASS();
    }
    TEST("objectives: next falls back to the largest lab gap when every "
         "product row is met or unmeasured") {
        json_set_array(&rows);
        fox_next_row(&rows, "lab_small", "min", 100, true, 150, "s", "lab");
        fox_next_row(&rows, "lab_big", "min", 100, true, 400, "s", "lab");
        fox_next_row(&rows, "prod_met", "min", 100, true, 90, "s", "prod");
        fox_mark_product(&rows, "prod_met");
        fox_next_row(&rows, "prod_ghost", "min", 100, false, 0, "s", "prod");
        fox_mark_product(&rows, "prod_ghost");
        FOX_ASSERT_NEXT(&rows, &next, "lab_big", 3000);
        ASSERT_STR_EQ(fox_row_str(&next, "class"), "lab");
        (void)zcl_objectives_render_screen(&rows, screen, sizeof(screen));
        ASSERT(strstr(screen, "\nnext: lab_big  400 vs 100 s - lab\n") != NULL);
        PASS();
    }
_test_next:;
    json_free(&next);
    json_free(&rows);
    return failures;
}

static int fox_case_node_cache(void)
{
    int failures = 0;
    char root[512];
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "node_cache");
    TEST("objectives: one run reads the status brief once for every node "
         "row, and a down node is asked once") {
        char brief[1024];
        (void)snprintf(brief, sizeof(brief), "%s/brief_once.json", root);
        ASSERT(fox_write(brief, "{\"hstar\":10,\"header_height\":12,"
                                "\"rss_mb\":900}"));
        struct zcl_objectives_node_cache cache = {0};
        struct zcl_objectives_options o = {0};
        o.brief = brief;
        o.datadir = FOX_NO_DATADIR;
        o.node_cache = &cache;
        struct zcl_objective_value a =
            zcl_objectives_measure(&o, "node_rss_mb");
        struct zcl_objective_value b =
            zcl_objectives_measure(&o, "node_tip_lag_blocks");
        ASSERT(a.measured && b.measured);
        ASSERT_EQ(a.value, (int64_t)900);
        ASSERT_EQ(b.value, (int64_t)2);
        ASSERT_EQ(cache.fetches, 1);
        zcl_objectives_node_cache_free(&cache);
        /* A node that does not answer is asked once, and every row says so. */
        struct zcl_objectives_node_cache down = {0};
        o.brief = FOX_NO_BRIEF;
        o.node_cache = &down;
        a = zcl_objectives_measure(&o, "node_rss_mb");
        b = zcl_objectives_measure(&o, "node_tip_lag_blocks");
        ASSERT(!a.measured && !b.measured);
        ASSERT(a.reason[0] != '\0' && b.reason[0] != '\0');
        ASSERT_EQ(down.fetches, 1);
        zcl_objectives_node_cache_free(&down);
        PASS();
    }
_test_next:;
    (void)test_rm_rf_recursive(root);
    return failures;
}

/* ── fresh_node_sync_eta_s: the C3 cold-sync stopwatch ledger ─────── */

#define FOX_SYNC_NOW ((int64_t)1800000000)
#define FOX_SYNC_DAY ((int64_t)86400)
#define FOX_SYNC_LOOPBACK "127.0.0.1:39070"
/* RFC 5737 documentation address: a stranger's peer, never loopback. */
#define FOX_SYNC_REMOTE "192.0.2.7:39070"
#define FOX_SYNC_STATUS_MAX (ZCL_OBJECTIVES_REASON_MAX + 32u)

/* Appends raw text to a ledger, creating it on first use. */
static bool fox_sync_put(const char *path, const char *text)
{
    FILE *f = fopen(path, "ab");
    bool wrote;
    if (!f)
        return false;
    wrote = fputs(text, f) >= 0;
    return fclose(f) == 0 && wrote;
}

/* Appends one stopwatch record. `wall` is a JSON literal: a number, null or a
 * string. */
static bool fox_sync_append(const char *path, int64_t ts, const char *wall,
                            const char *peer, const char *verdict)
{
    char line[512];
    (void)snprintf(line, sizeof(line),
                   "{\"ts\":%lld,\"verdict\":\"%s\",\"wall_clock_seconds\":%s,"
                   "\"peer\":\"%s\",\"build_commit\":\"abcdef1234567890\","
                   "\"node_bin_sha256\":\"00ff\"}\n",
                   (long long)ts, verdict, wall, peer);
    return fox_sync_put(path, line);
}

static struct zcl_objective_value fox_sync_measure(const char *path,
                                                   int64_t now)
{
    struct zcl_objectives_options o = {0};
    o.now = now;
    (void)setenv("ZCL_C3_STOPWATCH_HISTORY", path, 1);
    return zcl_objectives_measure(&o, "fresh_node_sync_eta_s");
}

static void fox_sync_status(const struct zcl_objective_value *v, char *out,
                            size_t cap)
{
    const struct zcl_objective_row *catalog;
    size_t n = zcl_objectives_catalog(&catalog);
    out[0] = '\0';
    for (size_t i = 0; i < n; i++) {
        if (strcmp(catalog[i].id, "fresh_node_sync_eta_s") == 0) {
            zcl_objectives_status(&catalog[i], v, out, cap);
            return;
        }
    }
}

static int fox_case_sync(void)
{
    int failures = 0;
    char root[512], path[1024], absent[1100], status[FOX_SYNC_STATUS_MAX];
    struct zcl_objective_value v;
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "sync");
    (void)snprintf(absent, sizeof(absent), "%s/none.jsonl", root);
    (void)snprintf(path, sizeof(path), "%s/history.jsonl", root);

    TEST("objectives: no stopwatch ledger is unmeasured by name") {
        v = fox_sync_measure(absent, FOX_SYNC_NOW);
        ASSERT(!v.measured);
        ASSERT_STR_EQ(v.reason, "no stopwatch ledger");
        PASS();
    }

    TEST("objectives: a newest stopwatch run older than 7 days is unmeasured, "
         "with its age and verdict") {
        (void)unlink(path);
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 8 * FOX_SYNC_DAY, "467",
                               FOX_SYNC_REMOTE, "pass"));
        v = fox_sync_measure(path, FOX_SYNC_NOW);
        ASSERT(!v.measured);
        ASSERT_STR_EQ(v.reason,
                      "no stopwatch run in 7 days (newest 192 h, verdict pass)");
        PASS();
    }

    TEST("objectives: a fresh run from a loopback peer is never graded met") {
        (void)unlink(path);
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 3600, "467",
                               FOX_SYNC_LOOPBACK, "pass"));
        v = fox_sync_measure(path, FOX_SYNC_NOW);
        ASSERT(!v.measured);
        ASSERT_STR_EQ(v.reason,
                      "local-peer proxy (peer=127.0.0.1:39070, build=abcdef12, "
                      "age=1 h); a real-network run is needed for met");
        fox_sync_status(&v, status, sizeof(status));
        ASSERT_STR_EQ(status,
                      "unmeasured(local-peer proxy (peer=127.0.0.1:39070, "
                      "build=abcdef12, age=1 h); a real-network run is needed "
                      "for met)");
        PASS();
    }

    TEST("objectives: a fresh non-loopback run of 467 s is met") {
        (void)unlink(path);
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 3600, "467",
                               FOX_SYNC_REMOTE, "pass"));
        v = fox_sync_measure(path, FOX_SYNC_NOW);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)467);
        fox_sync_status(&v, status, sizeof(status));
        ASSERT_STR_EQ(status, "met");
        PASS();
    }

    TEST("objectives: a fresh run that did not pass is UNMET, keeping its "
         "reason, however short its wall clock") {
        (void)unlink(path);
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 3600, "467",
                               FOX_SYNC_REMOTE, "pass"));
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 600, "12",
                               FOX_SYNC_REMOTE, "seam"));
        v = fox_sync_measure(path, FOX_SYNC_NOW);
        ASSERT(!v.measured);
        ASSERT(v.unmet);
        ASSERT_STR_EQ(v.reason, "newest stopwatch run did not pass (verdict "
                                "seam, wall 12 s, age 0 h)");
        (void)unlink(path);
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 600, "30",
                               FOX_SYNC_REMOTE, "fail"));
        v = fox_sync_measure(path, FOX_SYNC_NOW);
        ASSERT(!v.measured);
        ASSERT(v.unmet);
        fox_sync_status(&v, status, sizeof(status));
        ASSERT_STR_EQ(status, "unmet(newest stopwatch run did not pass "
                              "(verdict fail, wall 30 s, age 0 h))");
        PASS();
    }

    TEST("objectives: a newest FAIL row with no wall clock is the newest run, "
         "and is unmet with its reason") {
        (void)unlink(path);
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 90000, "616",
                               FOX_SYNC_REMOTE, "stalled-named"));
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 7200, "null",
                               FOX_SYNC_REMOTE, "fail"));
        v = fox_sync_measure(path, FOX_SYNC_NOW);
        ASSERT(!v.measured);
        ASSERT(v.unmet);
        fox_sync_status(&v, status, sizeof(status));
        ASSERT_STR_EQ(status, "unmet(newest stopwatch run did not pass "
                              "(verdict fail, wall none, age 2 h))");
        PASS();
    }

    TEST("objectives: a ledger with no run at all stays unmeasured, not unmet") {
        (void)unlink(path);
        ASSERT(fox_sync_put(path, "this is not json\n"));
        v = fox_sync_measure(path, FOX_SYNC_NOW);
        ASSERT(!v.measured);
        ASSERT(!v.unmet);
        fox_sync_status(&v, status, sizeof(status));
        ASSERT(strncmp(status, "unmeasured(", 11) == 0);
        v = fox_sync_measure(absent, FOX_SYNC_NOW);
        ASSERT(!v.measured);
        ASSERT(!v.unmet);
        PASS();
    }

    TEST("objectives: a fresh non-loopback run of 5000 s is unmet") {
        (void)unlink(path);
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 3600, "5000",
                               FOX_SYNC_REMOTE, "pass"));
        v = fox_sync_measure(path, FOX_SYNC_NOW);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)5000);
        fox_sync_status(&v, status, sizeof(status));
        ASSERT_STR_EQ(status, "unmet");
        PASS();
    }

    TEST("objectives: the newest record with a wall clock wins, not the first") {
        (void)unlink(path);
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 7200, "5000",
                               FOX_SYNC_REMOTE, "pass"));
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 600, "467",
                               FOX_SYNC_REMOTE, "pass"));
        v = fox_sync_measure(path, FOX_SYNC_NOW);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)467);
        PASS();
    }

    TEST("objectives: malformed, overlong and null-wall lines are skipped") {
        static char overlong[5002];
        (void)unlink(path);
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 7200, "900",
                               FOX_SYNC_REMOTE, "pass"));
        ASSERT(fox_sync_put(path, "this is not json\n"));
        memset(overlong, 'x', 5000);
        overlong[5000] = '\n';
        overlong[5001] = '\0';
        ASSERT(fox_sync_put(path, overlong));
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 3600, "467",
                               FOX_SYNC_REMOTE, "pass"));
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 60, "null",
                               FOX_SYNC_REMOTE, "pass"));
        ASSERT(fox_sync_append(path, FOX_SYNC_NOW - 30, "\"fast\"",
                               FOX_SYNC_REMOTE, "pass"));
        v = fox_sync_measure(path, FOX_SYNC_NOW);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)467);
        PASS();
    }

_test_next:;
    (void)setenv("ZCL_C3_STOPWATCH_HISTORY", FOX_NO_STOPWATCH, 1);
    (void)test_rm_rf_recursive(root);
    return failures;
}

static bool fox_attempt_alloc_ledger(const char *path, bool duplicate)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = true;
    for (int i = 1; ok && i <= 17; i++)
        ok = fprintf(f,
            "{\"note\":\"alloc-train\",\"state\":\"%s\","
            "\"ts\":\"1970-01-01T00:01:40Z\",\"attempt\":%d,"
            "\"started\":%d,\"landed_at\":200}\n",
            i == 17 ? "landed" : "failed", i, i) > 0;
    if (ok && duplicate)
        ok = fputs(
            "{\"note\":\"alloc-train\",\"state\":\"landed\","
            "\"ts\":\"1970-01-01T00:01:40Z\",\"attempt\":17,"
            "\"started\":17,\"landed_at\":200}\n", f) >= 0;
    return fclose(f) == 0 && ok;
}

static int fox_case_attempt_alloc(const char *root, unsigned fail_nth,
                                   bool duplicate, const char *objective,
                                   int64_t expected)
{
    int failures = 0;
    char path[1024];
    struct zcl_objectives_options o = {0};
    (void)snprintf(path, sizeof(path), "%s/attempt_alloc.jsonl", root);
    o.outcomes = path;
    TEST("objectives: incomplete attempt allocation is never measured") {
        printf("[%s, allocation %u, duplicate %d] ", objective, fail_nth,
               duplicate);
        ASSERT(fox_attempt_alloc_ledger(path, duplicate));
        if (fail_nth)
            zcl_alloc_fault_fail_nth("fleet_objectives_pairs", fail_nth);
        struct zcl_objective_value v = zcl_objectives_measure(&o, objective);
        bool consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(consumed);
        if (fail_nth) {
            ASSERT(!v.measured);
            ASSERT(strstr(v.reason, "unavailable rows") != NULL);
        } else {
            ASSERT(v.measured);
            ASSERT_EQ(v.value, expected);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int fox_case_attempt_allocations(void)
{
    int failures = 0;
    char root[512];
    static const struct { unsigned fail_nth; bool duplicate; } cases[] = {
        {0, false}, {0, true}, {1, false}, {2, false},
    };
    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "attempt_alloc");
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        failures += fox_case_attempt_alloc(root, cases[i].fail_nth,
            cases[i].duplicate, "landing_attempts_per_train", 17);
        failures += fox_case_attempt_alloc(root, cases[i].fail_nth,
            cases[i].duplicate, "landing_latency_s", 100);
    }
    (void)test_rm_rf_recursive(root);
    return failures;
}
int fox_shm_cases(void);
int fox_repair_cases(void);
int fox_pair_cases(void);
int fox_train_cases(void);
int test_fleet_objectives(void);
int test_fleet_objectives(void)
{
    int failures = 0;
    /* The node rows read this datadir; the leaf takes no datadir input. */
    (void)setenv("ZCL_LAND_OBJECTIVES_DATADIR", FOX_NO_DATADIR, 1);
    /* Never the real HOME ledger: every case that reaches the producer sees
     * a path that does not exist unless the case names its own fixture. */
    (void)setenv("ZCL_C3_STOPWATCH_HISTORY", FOX_NO_STOPWATCH, 1);
    (void)setenv("XDG_STATE_HOME", FOX_NO_STATE, 1);
    (void)setenv("ZCL_HOST_GC_RAM_SCRATCH_DIR", "", 1);
    failures += fox_case_sync();
    failures += fox_case_ledger_extent();
    failures += fox_case_ledger_blocks();
    failures += fox_case_windows();
    failures += fox_case_repeats();
    failures += fox_case_git();
    failures += fox_case_screen();
    failures += fox_case_next();
    failures += fox_case_node_cache();
    failures += fox_case_landing_snapshot();
    failures += fox_case_proof_snapshot();
    failures += fox_case_window_snapshot();
    failures += fox_case_window_failures();
    failures += fox_case_attempt_allocations();
    failures += fox_repair_cases();
    failures += fox_pair_cases();
    failures += fox_train_cases() + fox_shm_cases();
    char root[512];
    char outcomes_ok[1024], outcomes_missing[1024];
    char attempts_dir[1024], inflight_dir[1024];
    char lintc_dir[1024], lintc_big[1200], lintc_small[1200];
    char baseline_ok[1024], baseline_missing[1024];

    test_make_tmpdir(root, sizeof(root), "fleet_objectives", "root");
    (void)snprintf(outcomes_ok, sizeof(outcomes_ok), "%s/outcomes.jsonl",
                  root);
    (void)snprintf(outcomes_missing, sizeof(outcomes_missing),
                  "%s/no_such_outcomes.jsonl", root);
    (void)snprintf(attempts_dir, sizeof(attempts_dir), "%s/attempts", root);
    (void)snprintf(inflight_dir, sizeof(inflight_dir), "%s/inflight_only", root);
    (void)snprintf(lintc_dir, sizeof(lintc_dir), "%s/lintc", root);
    (void)snprintf(lintc_big, sizeof(lintc_big), "%s/big.c", lintc_dir);
    (void)snprintf(lintc_small, sizeof(lintc_small), "%s/small.c", lintc_dir);
    (void)snprintf(baseline_ok, sizeof(baseline_ok), "%s/baseline.txt",
                  root);
    (void)snprintf(baseline_missing, sizeof(baseline_missing),
                  "%s/no_such_baseline.txt", root);

    /* One TRAIN is identified by its `note` ("traintrainX"), never by `tip`
     * or `base` (both change on every rebase). Each row's `ts` is its SUBMIT
     * time and `started` its proof start; only the landed row's `landed_at`
     * says when it landed. The train is first submitted at epoch 36030,
     * fails twice, then the last submit (epoch 38460) lands at 38490: latency 30,
     * train total 2460 over 3 attempts (2430 before the final submit). A row
     * for a different train ("traintrainY") sits first in the file and must
     * not count toward either number. */
    ASSERT(fox_write(
        outcomes_ok,
        "{\"tip\":\"tipY1\",\"note\":\"traintrainY\",\"state\":\"conflict\","
        "\"ts\":\"1970-01-01T09:00:00Z\",\"started\":32000}\n"
        "{\"tip\":\"tipX1\",\"note\":\"traintrainX\",\"state\":\"failed\","
        "\"ts\":\"1970-01-01T10:00:30Z\",\"started\":36100,\"attempt\":1}\n"
        "{\"tip\":\"tipX2\",\"note\":\"traintrainX\",\"state\":\"failed\","
        "\"ts\":\"1970-01-01T10:20:00Z\",\"started\":37200,\"attempt\":1}\n"
        "{\"tip\":\"tipX3\",\"note\":\"traintrainX\",\"state\":\"landed\","
        "\"ts\":\"1970-01-01T10:41:00Z\",\"started\":38460,\"attempt\":1,"
        "\"landed_at\":38490}\n"
        "{\"note\":\"pairold\",\"state\":\"failed\",\"local\":\"o1\","
        "\"base\":\"b1\",\"ts\":\"1970-01-01T00:20:00Z\",\"started\":1000}\n"
        "{\"note\":\"pairdone\",\"state\":\"failed\",\"local\":\"d1\","
        "\"base\":\"b2\",\"ts\":\"1970-01-01T00:40:00Z\",\"started\":2000}\n"));

    /* Three attempts in the real layout. "o1-b1" and "d1-b2" are complete;
     * the ledger records d1-b2 later (started 2000 vs 1000), but o1-b1 has
     * the NEWER phases.txt mtime (a touched old attempt), so only a recorded
     * key lets d1-b2 win. "inflight" is the newest by mtime but has no
     * dimension_lint_and_test row yet, so it must be skipped. */
    ASSERT(fox_mkdir(attempts_dir));
    ASSERT(fox_attempt(attempts_dir, "o1-b1.aaaaaa", true, 797605, 177718, "470.7",
                       1100000000));
    ASSERT(fox_attempt(attempts_dir, "d1-b2.bbbbbb", true, 2506718, 178400, "1727.9",
                       1000000000));
    ASSERT(fox_attempt(attempts_dir, "newest_inflight", false, 0, 1, "1.0",
                       1200000000));
    ASSERT(fox_mkdir(inflight_dir));
    ASSERT(fox_attempt(inflight_dir, "only_inflight", false, 0, 1, "1.0",
                       1200000000));

    ASSERT(fox_mkdir(lintc_dir));
    ASSERT(fox_write_n_lines(lintc_big, 1501));
    ASSERT(fox_write_n_lines(lintc_small, 10));

    /* Seven pins among the lines the lint gate does not count: the
     * generated header, a blank line and an indented comment. */
    ASSERT(fox_write(baseline_ok,
                     "# check-cyclomatic-complexity baseline\n"
                     "# GENERATED - never hand-edit\n"
                     "\n"
                     "a/one.c:f1:16\n"
                     "a/two.c:f2:20\n"
                     "   # an indented comment\n"
                     "a/three.c:f3:17\n"
                     "a/four.c:f4:31\n"
                     "a/five.c:f5#2:18\n"
                     "\t\n"
                     "a/six.c:f6:15\n"
                     "a/seven.c:main:74\n"));

    TEST("objectives: the catalog and the answer have the same row count") {
        const struct zcl_objective_row *catalog;
        size_t n = zcl_objectives_catalog(&catalog);
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        ASSERT(fox_run(&c));
        const struct json_value *rows = json_get(&c.reply.data, "objectives");
        ASSERT(rows && rows->type == JSON_ARR);
        ASSERT_EQ(rows->num_children, n);
        /* One line per row plus the header, in the rendered text. */
        const char *text = fox_row_str(&c.reply.data, "text");
        ASSERT_EQ(fox_count_lines(text), (int64_t)n + 1);
        fox_end(&c);
        PASS();
    }

    TEST("objectives: every row is either produced or declared unmeasured") {
        const struct zcl_objective_row *catalog;
        size_t n = zcl_objectives_catalog(&catalog);
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        ASSERT(fox_run(&c));
        for (size_t i = 0; i < n; i++) {
            const struct json_value *row = fox_row(&c, catalog[i].id);
            ASSERT(row != NULL);
            const struct json_value *measured = json_get(row, "measured");
            ASSERT(measured && measured->type == JSON_BOOL);
            if (!json_get_bool(measured))
                ASSERT(json_get_str(json_get(row, "reason"))[0] != '\0');
        }
        fox_end(&c);
        PASS();
    }

    TEST("objectives: a three-attempt train yields its exact latency and "
        "attempt count, never counting the other train") {
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        ASSERT(fox_run(&c));
        const struct json_value *latency = fox_row(&c, "landing_latency_s");
        ASSERT(latency != NULL);
        ASSERT(json_get_bool(json_get(latency, "measured")));
        ASSERT_EQ(fox_row_int(latency, "value"), (int64_t)30);
        ASSERT_STR_EQ(fox_row_str(latency, "note"),
            "final submit to landed; queued 0s before proof start; train "
            "total 2460s over 3 attempts, 2430s before the final submit (queue "
            "wait 70s, resubmit gap unknown across the train)");
        const struct json_value *attempts =
            fox_row(&c, "landing_attempts_per_train");
        ASSERT(attempts != NULL);
        ASSERT(json_get_bool(json_get(attempts, "measured")));
        ASSERT_EQ(fox_row_int(attempts, "value"), (int64_t)3);
        fox_end(&c);
        PASS();
    }

    TEST("objectives: landing chronology rejects an invalid landed_at and "
         "preserves valid durations") {
        /* The submit ts is 36000; latency is landed_at - 36000. A landed_at
         * before the submit, zero, negative, a string or null is no landing
         * instant at all. */
        const char *landed[] = {"36001", "36000", "35999", "0", "-1",
                                "\"36000\"", "null"};
        const int64_t expected[] = {1, 0, -1, -1, -1, -1, -1};
        for (size_t i = 0; i < sizeof(landed) / sizeof(landed[0]); i++) {
            char fixture[256];
            (void)snprintf(fixture, sizeof(fixture),
                          "{\"note\":\"chronology\",\"state\":\"landed\","
                          "\"ts\":\"1970-01-01T10:00:00Z\",\"started\":36500,"
                          "\"landed_at\":%s,\"attempt\":1}\n", landed[i]);
            ASSERT(fox_write(outcomes_missing, fixture));
            struct fox_call c;
            fox_begin(&c);
            fox_set(&c, "outcomes", outcomes_missing);
            ASSERT(fox_run(&c));
            const struct json_value *row = fox_row(&c, "landing_latency_s");
            ASSERT(row != NULL);
            ASSERT_EQ(json_get_bool(json_get(row, "measured")), expected[i] >= 0);
            if (expected[i] < 0) {
                ASSERT(json_get(row, "value") == NULL);
                ASSERT(fox_row_str(row, "reason")[0] != '\0');
                ASSERT(strncmp(fox_row_str(row, "status"), "unmeasured(", 11) == 0);
            } else {
                ASSERT_EQ(fox_row_int(row, "value"), expected[i]);
                ASSERT_STR_EQ(fox_row_str(row, "status"), "met");
            }
            fox_end(&c);
        }
        ASSERT(remove(outcomes_missing) == 0);
        PASS();
    }

    TEST("objectives: an old landed row without landed_at stays unmeasured "
         "with a clear reason, never a latency from ts or started") {
        ASSERT(fox_write(outcomes_missing,
            "{\"note\":\"old\",\"state\":\"landed\","
            "\"ts\":\"1970-01-01T10:00:00Z\",\"started\":36900,"
            "\"attempt\":1}\n"));
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_missing);
        ASSERT(fox_run(&c));
        const struct json_value *row = fox_row(&c, "landing_latency_s");
        ASSERT(row != NULL);
        ASSERT(!json_get_bool(json_get(row, "measured")));
        ASSERT(strstr(fox_row_str(row, "reason"), "no landed_at") != NULL);
        fox_end(&c);
        ASSERT(remove(outcomes_missing) == 0);
        PASS();
    }

    TEST("objectives: an unparseable first-row submit time cannot fall "
         "through to a later row") {
        ASSERT(fox_write(outcomes_missing,
            "{\"note\":\"chronology\",\"state\":\"failed\","
            "\"ts\":\"not a time\"}\n"
            "{\"note\":\"chronology\",\"state\":\"landed\","
            "\"ts\":\"1970-01-01T10:00:00Z\",\"landed_at\":36001}\n"));
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_missing);
        ASSERT(fox_run(&c));
        const struct json_value *row = fox_row(&c, "landing_latency_s");
        ASSERT(row != NULL);
        ASSERT(!json_get_bool(json_get(row, "measured")));
        ASSERT(json_get(row, "value") == NULL);
        ASSERT(fox_row_str(row, "reason")[0] != '\0');
        ASSERT(strncmp(fox_row_str(row, "status"), "unmeasured(", 11) == 0);
        fox_end(&c);
        ASSERT(remove(outcomes_missing) == 0);
        PASS();
    }

    TEST("objectives: latency is the landed row's own submit to landed; the "
         "earlier failed submit is exposed in the note, not folded in") {
        /* The shape behind the live 56147 s reading (z23-r1 ledger seq
         * 3921 failed, seq 3953 landed): a lane's proof failed at 01:25:41,
         * it resubmitted 15 h later and the resubmit landed in 479 s. The
         * objective is the 479 s; the gap is reported, not folded in. */
        ASSERT(fox_write(outcomes_missing,
            "{\"seq\":1,\"note\":\"chronology\",\"state\":\"failed\","
            "\"ts\":\"1970-01-01T01:25:41Z\",\"attempt\":1,\"started\":17314,"
            "\"terminal_recorded_at\":17434}\n"
            "{\"seq\":2,\"note\":\"chronology\",\"state\":\"landed\","
            "\"ts\":\"1970-01-01T16:53:29Z\",\"attempt\":1,"
            "\"started\":60825,\"landed_at\":61288}\n"));
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_missing);
        ASSERT(fox_run(&c));
        const struct json_value *row = fox_row(&c, "landing_latency_s");
        ASSERT(row != NULL);
        ASSERT(json_get_bool(json_get(row, "measured")));
        ASSERT_EQ(fox_row_int(row, "value"), (int64_t)479);
        ASSERT_STR_EQ(fox_row_str(row, "status"), "met");
        ASSERT_STR_EQ(fox_row_str(row, "note"),
            "final submit to landed; queued 16s before proof start; train "
            "total 56147s over 2 attempts, 55668s before the final submit "
            "(queue "
            "wait 12189s, resubmit gap 43375s across the train)");
        fox_end(&c);
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_missing);
        ASSERT(fox_run(&c));
        const struct json_value *qw = fox_row(&c, "landing_queue_wait_s");
        ASSERT(qw != NULL);
        ASSERT(json_get_bool(json_get(qw, "measured")));
        ASSERT_EQ(fox_row_int(qw, "value"), (int64_t)12189);
        ASSERT_STR_EQ(fox_row_str(qw, "status"), "unmet");
        const struct json_value *gp = fox_row(&c, "landing_resubmit_gap_s");
        ASSERT(gp != NULL);
        ASSERT(json_get_bool(json_get(gp, "measured")));
        ASSERT_EQ(fox_row_int(gp, "value"), (int64_t)43375);
        ASSERT_STR_EQ(fox_row_str(gp, "status"), "unmet");
        fox_end(&c);
        ASSERT(remove(outcomes_missing) == 0);
        PASS();
    }

    TEST("objectives: a missing outcomes file yields unmeasured, never zero") {
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_missing);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        ASSERT(fox_run(&c));
        const struct json_value *latency = fox_row(&c, "landing_latency_s");
        ASSERT(latency != NULL);
        ASSERT(!json_get_bool(json_get(latency, "measured")));
        const char *reason = fox_row_str(latency, "reason");
        ASSERT(strstr(reason, "missing outcomes file") != NULL);
        ASSERT(strstr(reason, outcomes_missing) != NULL);
        fox_end(&c);
        PASS();
    }

    TEST("objectives: the real proof logs give lint, test and whole-proof "
         "walls from the newest COMPLETED attempt") {
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        ASSERT(fox_run(&c));
        const struct json_value *lint = fox_row(&c, "proof_lint_wall_s");
        ASSERT(lint != NULL);
        ASSERT(json_get_bool(json_get(lint, "measured")));
        ASSERT_EQ(fox_row_int(lint, "value"), (int64_t)178);
        const struct json_value *test_row = fox_row(&c, "proof_test_wall_s");
        ASSERT(test_row != NULL);
        ASSERT(json_get_bool(json_get(test_row, "measured")));
        ASSERT_EQ(fox_row_int(test_row, "value"), (int64_t)1728);
        const struct json_value *proof = fox_row(&c, "proof_wall_s");
        ASSERT(proof != NULL);
        ASSERT(json_get_bool(json_get(proof, "measured")));
        ASSERT_EQ(fox_row_int(proof, "value"), (int64_t)2507);
        ASSERT_EQ(fox_row_int(proof, "target"), (int64_t)900);
        ASSERT_STR_EQ(fox_row_str(proof, "status"), "unmet");
        fox_end(&c);
        PASS();
    }

    TEST("objectives: only an in-flight attempt is unmeasured, never zero") {
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", inflight_dir);
        ASSERT(fox_run(&c));
        const char *ids[] = {"proof_lint_wall_s", "proof_test_wall_s",
                             "proof_wall_s"};
        for (size_t i = 0; i < 3; i++) {
            const struct json_value *row = fox_row(&c, ids[i]);
            ASSERT(row != NULL);
            ASSERT(!json_get_bool(json_get(row, "measured")));
            ASSERT(strstr(fox_row_str(row, "reason"),
                          "no completed proof attempt") != NULL);
        }
        fox_end(&c);
        PASS();
    }

    TEST("objectives: the test wall comes from the producer's own "
         "<key>.test.log, not another *.test.log in the directory") {
        char dir[1024], decoy[1400];
        (void)snprintf(dir, sizeof(dir), "%s/two_test_logs", root);
        ASSERT(fox_mkdir(dir));
        ASSERT(fox_attempt(dir, "e1-b5.cccccc", true, 797605, 177718, "100.0",
                           1000000000));
        (void)snprintf(decoy, sizeof(decoy),
                       "%s/e1-b5.cccccc/logs/aaa.test.log", dir);
        ASSERT(fox_write(decoy, "ALL TESTS PASSED \xe2\x80\x94 0/1 groups "
                                "failed, 0 skipped (9.0s wall, 1 workers)\n"));
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", dir);
        ASSERT(fox_run(&c));
        const struct json_value *row = fox_row(&c, "proof_test_wall_s");
        ASSERT(row != NULL);
        ASSERT(json_get_bool(json_get(row, "measured")));
        ASSERT_EQ(fox_row_int(row, "value"), (int64_t)100);
        fox_end(&c);
        PASS();
    }

    TEST("objectives: with no producer-named log, the smallest-named "
         "*.test.log that carries a wall line wins") {
        char dir[1024], path[1400];
        (void)snprintf(dir, sizeof(dir), "%s/scan_test_logs", root);
        ASSERT(fox_mkdir(dir));
        ASSERT(fox_attempt(dir, "s1-b6.dddddd", true, 797605, 177718, "1.0",
                           1000000000));
        (void)snprintf(path, sizeof(path), "%s/s1-b6.dddddd/logs/s1-b6.test.log",
                       dir);
        ASSERT(unlink(path) == 0);
        (void)snprintf(path, sizeof(path), "%s/s1-b6.dddddd/logs/zzz.test.log",
                       dir);
        ASSERT(fox_write(path, "no wall line here\n"));
        (void)snprintf(path, sizeof(path), "%s/s1-b6.dddddd/logs/nnn.test.log",
                       dir);
        ASSERT(fox_write(path, "ALL TESTS PASSED \xe2\x80\x94 0/1 groups "
                               "failed, 0 skipped (77.0s wall, 1 workers)\n"));
        (void)snprintf(path, sizeof(path), "%s/s1-b6.dddddd/logs/mmm.test.log",
                       dir);
        ASSERT(fox_write(path, "ALL TESTS PASSED \xe2\x80\x94 0/1 groups "
                               "failed, 0 skipped (55.0s wall, 1 workers)\n"));
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", dir);
        ASSERT(fox_run(&c));
        const struct json_value *row = fox_row(&c, "proof_test_wall_s");
        ASSERT(row != NULL);
        ASSERT(json_get_bool(json_get(row, "measured")));
        ASSERT_EQ(fox_row_int(row, "value"), (int64_t)55);
        fox_end(&c);
        PASS();
    }

    TEST("objectives: a cached test pass is never reported as the test "
         "wall") {
        char dir[1024], path[1400];
        (void)snprintf(dir, sizeof(dir), "%s/cached_test_log", root);
        ASSERT(fox_mkdir(dir));
        ASSERT(fox_attempt(dir, "c1-b7.eeeeee", true, 797605, 177718, "1.0",
                           1000000000));
        (void)snprintf(path, sizeof(path), "%s/c1-b7.eeeeee/logs/c1-b7.test.log",
                       dir);
        ASSERT(fox_write(path, "ALL TESTS PASSED (CACHED) \xe2\x80\x94 0/1 "
                               "groups failed, 0 skipped (0.1s wall, 1 "
                               "workers)\n"));
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", dir);
        ASSERT(fox_run(&c));
        const struct json_value *row = fox_row(&c, "proof_test_wall_s");
        ASSERT(row != NULL);
        ASSERT(!json_get_bool(json_get(row, "measured")));
        fox_end(&c);
        PASS();
    }

    TEST("objectives: the lint ceiling count is exact, and the cyclomatic "
        "baseline count matches its file") {
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        ASSERT(fox_run(&c));
        const struct json_value *ceiling =
            fox_row(&c, "lint_families_over_ceiling");
        ASSERT(ceiling != NULL);
        ASSERT(json_get_bool(json_get(ceiling, "measured")));
        ASSERT_EQ(fox_row_int(ceiling, "value"), (int64_t)1);
        const struct json_value *cap =
            fox_row(&c, "functions_over_complexity_cap");
        ASSERT(cap != NULL);
        ASSERT(json_get_bool(json_get(cap, "measured")));
        ASSERT_EQ(fox_row_int(cap, "value"), (int64_t)7);
        fox_end(&c);
        PASS();
    }

    TEST("objectives: an absent cyclomatic baseline is unmeasured by name") {
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_missing);
        ASSERT(fox_run(&c));
        const struct json_value *cap =
            fox_row(&c, "functions_over_complexity_cap");
        ASSERT(cap != NULL);
        ASSERT(!json_get_bool(json_get(cap, "measured")));
        fox_end(&c);
        PASS();
    }

    TEST("objectives: the undeclared eta is unmeasured, by name; tokens "
        "names its missing ledger") {
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        ASSERT(fox_run(&c));
        const struct json_value *eta = fox_row(&c, "fresh_node_sync_eta_s");
        ASSERT(eta != NULL);
        ASSERT_STR_EQ(fox_row_str(eta, "status"),
                     "unmeasured(no stopwatch ledger)");
        const struct json_value *tok =
            fox_row(&c, "tokens_per_landed_commit");
        ASSERT(tok != NULL);
        ASSERT(strncmp(fox_row_str(tok, "status"),
                       "unmeasured(missing experiment ledger", 36) == 0);
        fox_end(&c);
        PASS();
    }

    TEST("objectives: --json parses field by field, one row at a time") {
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        ASSERT(fox_run(&c));
        ASSERT_STR_EQ(fox_row_str(&c.reply.data, "schema"),
                     ZCL_OBJECTIVES_SCHEMA);
        const struct json_value *row = fox_row(&c, "proof_lint_wall_s");
        ASSERT(row != NULL);
        ASSERT_STR_EQ(fox_row_str(row, "source"), "lint.log");
        ASSERT_STR_EQ(fox_row_str(row, "direction"), "min");
        ASSERT_STR_EQ(fox_row_str(row, "unit"), "s");
        ASSERT_EQ(fox_row_int(row, "target"), (int64_t)300);
        ASSERT(fox_row_str(row, "why")[0] != '\0');
        ASSERT_STR_EQ(fox_row_str(row, "status"), "met");
        fox_end(&c);
        PASS();
    }

    TEST("objectives: a generated-churn row exists over a fixture repo, its "
        "VALUE never asserted") {
        char repo[1024];
        (void)snprintf(repo, sizeof(repo), "%s/repo", root);
        ASSERT(fox_mkdir(repo));
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        fox_set(&c, "repo", repo);
        ASSERT(fox_run(&c));
        const struct json_value *row = fox_row(&c, "generated_churn_10d");
        ASSERT(row != NULL);
        ASSERT_STR_EQ(fox_row_str(row, "id"), "generated_churn_10d");
        ASSERT_STR_EQ(fox_row_str(row, "source"), "git_log");
        fox_end(&c);
        PASS();
    }

    TEST("objectives: the command result carries a screen, one ASCII line "
         "per objective plus the lab summary") {
        const struct zcl_objective_row *catalog;
        size_t n = zcl_objectives_catalog(&catalog);
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        ASSERT(fox_run(&c));
        const char *screen = fox_row_str(&c.reply.data, "screen");
        ASSERT_EQ(fox_count_lines(screen), (int64_t)n + 2);
        for (const char *p = screen; *p; p++)
            ASSERT(*p == '\n' || (*p >= 0x20 && *p <= 0x7e));
        ASSERT(strstr(screen, "proof_lint_wall_s") != NULL);
        ASSERT(strstr(screen, "[####################] 178/300 met") != NULL);
        const char *last = strstr(screen, "lab: met ");
        ASSERT(last != NULL);
        char total[64];
        (void)snprintf(total, sizeof(total), " of %zu, unmeasured ", n);
        ASSERT(strstr(last, total) != NULL);
        /* The whole reply must fit the leaf's declared response budget. */
        ASSERT(c.request.spec != NULL);
        ASSERT(c.request.spec->budget_bytes >= 0);
        ASSERT(json_size(&c.reply.data) + 1024 <= (size_t)c.request.spec->budget_bytes);
        fox_end(&c);
        PASS();
    }

    TEST("objectives: the command result names the next target, the same "
         "row the screen closes on") {
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", outcomes_ok);
        fox_set(&c, "attempts_dir", attempts_dir);
        fox_set(&c, "lintc_dir", lintc_dir);
        fox_set(&c, "baseline", baseline_ok);
        ASSERT(fox_run(&c));
        const struct json_value *next = json_get(&c.reply.data, "next");
        ASSERT(next != NULL);
        ASSERT_EQ(next->type, JSON_OBJ);
        const char *id = fox_row_str(next, "id");
        const struct json_value *row = fox_row(&c, id);
        ASSERT(row != NULL);
        ASSERT_STR_EQ(fox_row_str(row, "status"), "unmet");
        ASSERT_EQ(fox_row_int(next, "value"), fox_row_int(row, "value"));
        ASSERT_EQ(fox_row_int(next, "target"), fox_row_int(row, "target"));
        ASSERT_STR_EQ(fox_row_str(next, "direction"), fox_row_str(row, "direction"));
        ASSERT_STR_EQ(fox_row_str(next, "unit"), fox_row_str(row, "unit"));
        ASSERT_STR_EQ(fox_row_str(next, "why"), fox_row_str(row, "why"));
        /* The fixture ledger's train needs 3 attempts against a target of 1,
         * a gap of 2; whatever else is unmet, the pick is at least that big. */
        ASSERT(fox_gap_milli(next) >= 2000);
        char want[160];
        (void)snprintf(want, sizeof(want), "\nnext: %s  %lld vs %lld ", id,
                       (long long)fox_row_int(next, "value"),
                       (long long)fox_row_int(next, "target"));
        ASSERT(strstr(fox_row_str(&c.reply.data, "screen"), want) != NULL);
        fox_end(&c);
        PASS();
    }

    TEST("objectives: with nothing measurable next is null in the reply and "
         "the screen says nothing is measured") {
        char none_outcomes[1024], none_baseline[1024], none_attempts[1024];
        char none_lintc[1024], plain[1024];
        (void)snprintf(none_outcomes, sizeof(none_outcomes), "%s/none.jsonl", root);
        (void)snprintf(none_baseline, sizeof(none_baseline), "%s/none.txt", root);
        (void)snprintf(none_attempts, sizeof(none_attempts), "%s/none_attempts",
                       root);
        (void)snprintf(none_lintc, sizeof(none_lintc), "%s/none_lintc", root);
        (void)snprintf(plain, sizeof(plain), "%s/plain_repo", root);
        ASSERT(fox_mkdir(plain));
        (void)setenv("GIT_CEILING_DIRECTORIES", root, 1);
        struct fox_call c;
        fox_begin(&c);
        fox_set(&c, "outcomes", none_outcomes);
        fox_set(&c, "attempts_dir", none_attempts);
        fox_set(&c, "lintc_dir", none_lintc);
        fox_set(&c, "baseline", none_baseline);
        fox_set(&c, "repo", plain);
        ASSERT(fox_run(&c));
        (void)unsetenv("GIT_CEILING_DIRECTORIES");
        const struct json_value *next = json_get(&c.reply.data, "next");
        ASSERT(next != NULL);
        ASSERT_EQ(next->type, JSON_NULL);
        ASSERT(strstr(fox_row_str(&c.reply.data, "screen"),
                      "next: none - no objective is measured yet\n") != NULL);
        fox_end(&c);
        PASS();
    }

    TEST("objectives: the cyclomatic count is the gate's pin rows only, and "
         "a malformed row is unmeasured") {
        char bad[1024];
        (void)snprintf(bad, sizeof(bad), "%s/bad_baseline.txt", root);
        ASSERT(fox_write(bad, "# header\n\na/one.c:f:16\nnot a pin row\n"));
        struct zcl_objectives_options o = {0};
        o.baseline = baseline_ok;
        struct zcl_objective_value v =
            zcl_objectives_measure(&o, "functions_over_complexity_cap");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)7); /* six of the thirteen lines are not pins */
        o.baseline = bad;
        v = zcl_objectives_measure(&o, "functions_over_complexity_cap");
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "malformed pin row") != NULL);
        PASS();
    }

    TEST("objectives: node_rss_mb and node_tip_lag_blocks are measured from "
         "a status-brief fixture") {
        char brief[1024], nolag[1024], junk[1024];
        (void)snprintf(brief, sizeof(brief), "%s/brief.json", root);
        (void)snprintf(nolag, sizeof(nolag), "%s/brief_nolag.json", root);
        (void)snprintf(junk, sizeof(junk), "%s/brief_junk.json", root);
        ASSERT(fox_write(brief, "{\"hstar\":1000,\"header_height\":1004,"
                                "\"peer_best\":1007,\"gap\":3,"
                                "\"rss_mb\":2200,\"serving\":true}"));
        ASSERT(fox_write(nolag, "{\"hstar\":1000,\"gap\":5}"));
        ASSERT(fox_write(junk, "not json"));
        struct zcl_objective_value v =
            fox_measure(brief, FOX_NO_DATADIR, "node_rss_mb");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)2200);
        /* The larger of the header and peer heights, less the served tip. */
        v = fox_measure(brief, FOX_NO_DATADIR, "node_tip_lag_blocks");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)7);
        /* No reference height: the node's own gap stands. */
        v = fox_measure(nolag, FOX_NO_DATADIR, "node_tip_lag_blocks");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)5);
        /* A brief without rss_mb is unmeasured, never zero. */
        v = fox_measure(nolag, FOX_NO_DATADIR, "node_rss_mb");
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "rss_mb") != NULL);
        /* Through the command: both rows and a 1 GB target judged. */
        struct fox_call c;
        fox_begin_bare(&c);
        fox_set(&c, "brief", brief);
        ASSERT(fox_run(&c));
        const struct json_value *rss = fox_row(&c, "node_rss_mb");
        ASSERT(rss != NULL);
        ASSERT_STR_EQ(fox_row_str(rss, "class"), "product");
        ASSERT_STR_EQ(fox_row_str(rss, "status"), "unmet");
        ASSERT_EQ(fox_row_int(rss, "value"), (int64_t)2200);
        /* A product row is unmet, so next is a product row, whatever the
         * lab gaps are. */
        ASSERT_STR_EQ(fox_row_str(json_get(&c.reply.data, "next"), "class"),
                      "product");
        fox_end(&c);
        v = fox_measure(junk, FOX_NO_DATADIR, "node_rss_mb");
        ASSERT(!v.measured);
        PASS();
    }

    TEST("objectives: with no node the product rows are unmeasured with a "
         "reason") {
        const char *ids[] = {"node_rss_mb", "node_tip_lag_blocks",
                             "node_warm_restart_s"};
        for (size_t i = 0; i < 3; i++) {
            struct zcl_objective_value v =
                fox_measure(FOX_NO_BRIEF, FOX_NO_DATADIR, ids[i]);
            ASSERT(!v.measured);
            ASSERT(v.reason[0] != '\0');
        }
        PASS();
    }

    TEST("objectives: node_warm_restart_s is the boot beacon's seconds to "
         "serving, and unmeasured while the boot is not serving") {
        char dd[1024];
        (void)snprintf(dd, sizeof(dd), "%s/beacon", root);
        ASSERT(fox_mkdir(dd));
        ASSERT(fox_boot_beacon(dd, BOOT_STAGE_READY, 137));
        struct zcl_objective_value v =
            fox_measure(FOX_NO_BRIEF, dd, "node_warm_restart_s");
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)137);
        ASSERT(strstr(v.note, "started_unix=1000") != NULL);
        ASSERT(strstr(v.note, "updated_unix=1137") != NULL);
        ASSERT(strstr(v.note, "source identity unavailable") != NULL);
        ASSERT(strstr(v.note, "slowest completed interval") == NULL);
        char path[1200];
        (void)snprintf(path, sizeof(path), "%s/boot_status.json", dd);
        ASSERT(fox_boot_source_attribution(path, dd));
        ASSERT(fox_boot_interval_command(dd, path));
        ASSERT(fox_write(path, "{\"schema\":\"zcl.boot_status.v1\",\"phase\":\"serving\",\"stage\":\"ready\",\"stage_ordinal\":9,\"height\":100,\"rpc_bound\":true,\"serving\":true,\"started_unix\":0,\"updated_unix\":0,\"elapsed_s\":0}"));
        v = fox_measure(FOX_NO_BRIEF, dd, "node_warm_restart_s");
        ASSERT(v.measured);
        ASSERT(strstr(v.note, "started_unix=unavailable") != NULL);
        ASSERT(strstr(v.note, "updated_unix=unavailable") != NULL);
        ASSERT(fox_boot_beacon(dd, BOOT_STAGE_DB_OPEN, 40));
        v = fox_measure(FOX_NO_BRIEF, dd, "node_warm_restart_s");
        ASSERT(!v.measured);
        ASSERT(strstr(v.reason, "not reached serving") != NULL);
        PASS();
    }

    TEST("objectives: with no datadir named the node rows read the release "
         "default under HOME, as z23 status does, and a missing node stays "
         "unmeasured") {
        char home[1024], rel[1100];
        const char *old_home = getenv("HOME");
        char saved[1024] = "";
        struct zcl_objectives_options o = {0};
        if (old_home)
            (void)snprintf(saved, sizeof(saved), "%s", old_home);
        (void)snprintf(home, sizeof(home), "%s/homefix", root);
        (void)snprintf(rel, sizeof(rel), "%s/%s", home,
                       ZCL_CLI_RELEASE_DATADIR);
        ASSERT(fox_mkdir(home));
        ASSERT(fox_mkdir(rel));
        /* No ASSERT while HOME is faked: a failing ASSERT jumps past the
         * restore and would leave the fake HOME for every later group. */
        (void)setenv("HOME", home, 1);
        struct zcl_objective_value absent =
            zcl_objectives_measure(&o, "node_warm_restart_s");
        bool beacon = fox_boot_beacon(rel, BOOT_STAGE_READY, 104);
        struct zcl_objective_value v =
            zcl_objectives_measure(&o, "node_warm_restart_s");
        if (old_home)
            (void)setenv("HOME", saved, 1);
        else
            (void)unsetenv("HOME");
        ASSERT(!absent.measured);
        ASSERT(absent.reason[0] != '\0');
        ASSERT(beacon);
        ASSERT(v.measured);
        ASSERT_EQ(v.value, (int64_t)104);
        PASS();
    }

_test_next:;
    (void)test_rm_rf_recursive(root);
    failures += fox_line_read_error();
    if (failures == 0)
        printf("test_fleet_objectives: all passed\n");
    else
        printf("test_fleet_objectives: %d FAILED\n", failures);
    return failures;
}

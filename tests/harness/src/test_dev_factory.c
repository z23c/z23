/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Acceptance tests for dev.factory (tools/command/native_dev_factory.c):
 * one fixture per metric, written under a test tmpdir and handed to the leaf
 * through the ZCL_DEV_FACTORY_* path overrides. Every timestamp is relative
 * to the wall clock at the start of the test, so the window arithmetic is
 * exact whatever the date. */

#include "test/test_core.h"

#include "command/native_command.h"
#include "dev/dev_proof.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
int test_dev_factory(void);
int test_dev_factory(void)
{
    printf("test_dev_factory: skipped on Windows\n");
    return 0;
}
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define DFX_HOUR 3600
#define DFX_NAME_40A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define DFX_NAME_40B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define DFX_NAME_40C "cccccccccccccccccccccccccccccccccccccccc"
#define DFX_PROOF_ID DFX_NAME_40A "aaaaaaaaaaaaaaaaaaaaaaaa"

struct dfx_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void dfx_begin(struct dfx_call *c)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    c->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), "dev.agent.factory", NULL);
    zcl_command_reply_init(&c->reply, "zcl.dev_factory.v1");
}

static void dfx_end(struct dfx_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static void dfx_run(struct dfx_call *c, int64_t hours)
{
    dfx_begin(c);
    if (hours >= 0)
        (void)json_push_kv_int(&c->input, "hours", hours);
    zcl_native_handle_dev_factory(&c->request, &c->reply);
}

static bool dfx_ok(const struct dfx_call *c)
{
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

/* Walk a dotted path of object keys. */
static const struct json_value *dfx_at(const struct dfx_call *c,
                                       const char *path)
{
    char buf[256];
    const struct json_value *v = &c->reply.data;
    char *save = NULL;
    (void)snprintf(buf, sizeof(buf), "%s", path);
    for (char *k = strtok_r(buf, ".", &save); k && v;
         k = strtok_r(NULL, ".", &save))
        v = json_get(v, k);
    return v;
}

static double dfx_num(const struct dfx_call *c, const char *path)
{
    const struct json_value *v = dfx_at(c, path);
    if (v && v->type == JSON_INT)
        return (double)json_get_int(v);
    if (v && v->type == JSON_REAL)
        return json_get_real(v);
    return -12345.0;
}

static bool dfx_near(const struct dfx_call *c, const char *path, double want)
{
    double got = dfx_num(c, path);
    double d = got - want;
    return d < 0.01 && d > -0.01;
}

static bool dfx_str_is(const struct dfx_call *c, const char *path,
                       const char *want)
{
    const struct json_value *v = dfx_at(c, path);
    return v && v->type == JSON_STR && strcmp(json_get_str(v), want) == 0;
}

static bool dfx_is_null(const struct dfx_call *c, const char *path)
{
    const struct json_value *v = dfx_at(c, path);
    return v && v->type == JSON_NULL;
}

static bool dfx_bool_is(const struct dfx_call *c, const char *path, bool want)
{
    const struct json_value *v = dfx_at(c, path);
    return v && v->type == JSON_BOOL && json_get_bool(v) == want;
}

static void dfx_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "w");
    if (!fp) {
        fprintf(stderr, "dev_factory fixture: cannot write %s\n", path);
        abort();
    }
    (void)fputs(text, fp);
    (void)fclose(fp);
}

static void dfx_mkdirs(const char *path)
{
    char buf[1024];
    (void)snprintf(buf, sizeof(buf), "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(buf, 0700);
            *p = '/';
        }
    }
    (void)mkdir(buf, 0700);
}

static void dfx_age(const char *path, long age_s)
{
    struct timeval tv[2];
    gettimeofday(&tv[0], NULL);
    tv[0].tv_sec -= age_s;
    tv[1] = tv[0];
    (void)utimes(path, tv);
}

static void dfx_iso(long t, char *out, size_t cap)
{
    time_t tt = (time_t)t;
    struct tm tmv;
    gmtime_r(&tt, &tmv);
    (void)strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

/* One devbuild ledger row. */
static void dfx_job_line(char *out, size_t cap, const char *project, long q,
                         long started, long ended, double wait_s, double run_s,
                         double cpu_s, int rc, const char *tree,
                         const char *cmd, const char *cwd)
{
    (void)snprintf(out, cap,
                   "{\"project\":\"%s\",\"cwd\":\"%s\",\"queued\":%ld,"
                   "\"started\":%ld,\"ended\":%ld,\"wait_s\":%.1f,"
                   "\"run_s\":%.1f,\"cpu_s\":%.1f,\"rc\":%d,\"lane\":1,"
                   "\"mem_peak_mib\":10,\"tree\":\"%s\",\"cmd\":\"%s\"}\n",
                   project, cwd, q, started, ended, wait_s, run_s, cpu_s, rc,
                   tree, cmd);
}

static void dfx_jobs_fixture(const char *path, long now)
{
    char all[16384];
    char row[1024];
    size_t n = 0;
    const char *lane = "/srv/wt/feat";
    const char *lwt = "/srv/.local/state/z23/dev/land/wt/x/dev/land/wt";
#define DFX_ADD(...)                                                       \
    do {                                                                   \
        dfx_job_line(row, sizeof(row), __VA_ARGS__);                       \
        n += (size_t)snprintf(all + n, sizeof(all) - n, "%s", row);        \
    } while (0)
    /* land drive 1800 s and an overlapping land step: union is 2600 s */
    DFX_ADD("z23", now - 3700, now - 3600, now - 1800, 100, 1800, 900, 0, "t1",
            "z23-dev dev land drive", lwt);
    DFX_ADD("z23", now - 2500, now - 2400, now - 1000, 100, 1400, 700, 1, "t2",
            "z23-dev dev land step", lwt);
    /* lint twice, same tree/cmd/cwd: one duplicate, one failed */
    DFX_ADD("z23", now - 600, now - 500, now - 400, 10, 100, 10, 0, "tA",
            "make lint", lane);
    DFX_ADD("z23", now - 580, now - 500, now - 400, 30, 100, 10, 1, "tA",
            "make lint", lane);
    DFX_ADD("z23", now - 400, now - 300, now - 200, 10, 100, 50, 0, "tB",
            "make -j28 z23", lane);
    /* ends after now: run time is clipped to 100 s */
    DFX_ADD("z23", now - 150, now - 100, now + 500, 5, 600, 1, 0, "tC",
            "make t-fast-exact ONLY=x", lane);
    /* empty tree never counts as a duplicate */
    DFX_ADD("z23", now - 60, now - 50, now - 50, 0, 0, 0, 0, "", "ls", lane);
    DFX_ADD("z23", now - 60, now - 50, now - 50, 0, 0, 0, 0, "", "ls", lane);
    /* another project, and one queued before the 48 h window */
    DFX_ADD("other", now - 60, now - 50, now - 40, 0, 10, 1, 0, "tZ", "make",
            lane);
    DFX_ADD("z23", now - 49 * DFX_HOUR, now - 49 * DFX_HOUR + 5,
            now - 49 * DFX_HOUR + 50, 5, 45, 1, 0, "tY", "make old", lane);
    n += (size_t)snprintf(all + n, sizeof(all) - n, "this is not json\n");
#undef DFX_ADD
    dfx_write(path, all);
}

static void dfx_outcomes_fixture(const char *path, long now)
{
    char all[4096];
    char ts1[40], ts2[40], tsold[40];
    dfx_iso(now - DFX_HOUR, ts1, sizeof(ts1));
    dfx_iso(now - 2 * DFX_HOUR, ts2, sizeof(ts2));
    dfx_iso(now - 49 * DFX_HOUR, tsold, sizeof(tsold));
    (void)snprintf(
        all, sizeof(all),
        "{\"ts\":\"%s\",\"state\":\"landed\",\"seq\":1,\"detail\":\"ok\",\"lifecycle\":{"
        "\"task_id\":\"one\",\"attempt_id\":\"1.2\",\"previous_attempt_id\":\"1.1\","
        "\"retry_count\":3,\"attempts_omitted\":2,\"attempts\":[{\"attempt_id\":\"1.1\",\"attempt_started_unix_us\":140,"
        "\"attempt_finished_unix_us\":150}],\"claim_started_unix_us\":100,"
        "\"first_submitted_unix_us\":120,\"first_started_unix_us\":140,"
        "\"attempt_started_unix_us\":160,\"attempt_finished_unix_us\":200,"
        "\"input_tokens\":0,\"context_elapsed_us\":40,\"review_elapsed_us\":50,"
        "\"proof_attempt_id\":\"" DFX_PROOF_ID "\"}}\n"
        "{\"ts\":\"%s\",\"state\":\"landed\",\"seq\":2,\"detail\":\"ok\",\"lifecycle\":{"
        "\"task_id\":\"two\",\"attempt_id\":\"2.1\",\"input_tokens\":20,"
        "\"context_elapsed_us\":20,\"review_elapsed_us\":80,\"output_tokens\":-1}}\n"
        "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":3,\"detail\":\"boom\",\"lifecycle\":{"
        "\"task_id\":\"three\",\"attempt_id\":\"3.1\",\"reviewed_candidate_id\":\"old\","
        "\"candidate_id\":\"new\",\"review_elapsed_us\":400}}\n"
        "{\"ts\":\"%s\",\"state\":\"conflict\",\"seq\":4,\"detail\":\"boom\"}\n"
        "{\"ts\":\"%s\",\"state\":\"cancelled\",\"seq\":5,"
        "\"detail\":\"operator cancelled\"}\n"
        "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":6,\"detail\":\"too old\"}\n"
        "{broken\n",
        ts1, ts2, ts1, ts2, ts1, tsold);
    dfx_write(path, all);
}

static void dfx_attempt(const char *dir, const char *name, const char *phases,
                        const char *selection, long age_s)
{
    char path[1400];
    char sub[1400];
    (void)snprintf(sub, sizeof(sub), "%s/%s/logs", dir, name);
    dfx_mkdirs(sub);
    (void)snprintf(path, sizeof(path), "%s/%s/phases.txt", dir, name);
    dfx_write(path, phases);
    if (selection) {
        (void)snprintf(path, sizeof(path), "%s/%s/logs/a.test-selection.log",
                       dir, name);
        dfx_write(path, selection);
    }
    (void)snprintf(path, sizeof(path), "%s/%s", dir, name);
    dfx_age(path, age_s);
}

static bool dfx_attempts_fixture(const char *root, const char *dir)
{
    char attempt[1400], path[1600];
    const char *real =
        "step=compile status=ok elapsed_ms=1000\n"
        "elapsed_ms=120000 step=test status=ok\n"
        "step=test_shadow elapsed_ms=64922\n"
        "step=test_shadow_seed elapsed_ms=83432\n"
        "detail=step=test elapsed_ms=19\n"
        "lint_wall_ms=5000\n"
        "proof_cpu_self_ms=600000\n"
        "proof_cpu_children_ms=3000000\n"
        "queue_lock_wait_ms=7000\n";
    dfx_mkdirs(dir);
    char bound[2048];
    (void)snprintf(bound, sizeof(bound), "step=attempt proof_attempt_id=" DFX_PROOF_ID
                   " attempt=" DFX_NAME_40A "-" DFX_NAME_40B ".s1 local=" DFX_NAME_40A
                   " base=" DFX_NAME_40B "\n%s", real);
    dfx_attempt(dir, DFX_NAME_40A "-" DFX_NAME_40B ".s1", bound,
                "test_selection=exact reason=none groups_selected=3\n", 60);
    dfx_attempt(dir, DFX_NAME_40A "-" DFX_NAME_40B ".s2", real,
                "test_selection=universal reason=header_change "
                "groups_selected=900\n", 120);
    dfx_attempt(dir, DFX_NAME_40C "-" DFX_NAME_40B ".partia",
                "queue_lock_wait_ms=2000\nstep=test-needs elapsed_ms=200\n", NULL, 30);
    if (!zcl_dev_proof_test_failure_attempt_prepare(root, DFX_NAME_40C,
            DFX_NAME_40B, attempt, sizeof(attempt)) ||
        !zcl_dev_proof_test_failure_attempt_settle(root, DFX_NAME_40C,
            DFX_NAME_40B, attempt, "proof_generation_gitlink_checkout_failed"))
        return false;
    (void)snprintf(path, sizeof(path), "%s/phases.txt", attempt);
    dfx_write(path, "step=test-needs elapsed_ms=300 exit=1\n");
    if (!zcl_dev_proof_test_failure_attempt_prepare(root, DFX_NAME_40C,
            DFX_NAME_40A, attempt, sizeof(attempt))) return false;
    (void)snprintf(path, sizeof(path), "%s/logs/failure.txt", attempt);
    dfx_write(path, "proof_generation_gitlink_checkout_failed\n");
    if (!zcl_dev_proof_test_failure_attempt_prepare(root, DFX_NAME_40C,
            DFX_NAME_40A, attempt, sizeof(attempt)) ||
        !zcl_dev_proof_test_failure_attempt_settle(root, DFX_NAME_40C,
            DFX_NAME_40A, attempt, "proof_interrupted_cancelled")) return false;
    if (!zcl_dev_proof_test_failure_attempt_prepare(root, DFX_NAME_40C,
            DFX_NAME_40A, attempt, sizeof(attempt)) ||
        !zcl_dev_proof_test_failure_attempt_settle(root, DFX_NAME_40C,
            DFX_NAME_40A, attempt, "proof_producer_source_mismatch")) return false;
    dfx_attempt(dir, DFX_NAME_40C "-" DFX_NAME_40A ".s1", real, NULL,
                49 * DFX_HOUR);
    return true;
}

/* Two cwds, a first and a second job each. cwd_a has a failed second run
 * whose verdict (written by the test) ends with it; cwd_b's failed second
 * run has no verdict. */
static void dfx_cold_fixture(const char *path, const char *cwd_a,
                             const char *cwd_b, long now)
{
    char all[4096], row[1024];
    size_t n = 0;
#define DFX_COLD(...)                                                      \
    do {                                                                   \
        dfx_job_line(row, sizeof(row), __VA_ARGS__);                       \
        n += (size_t)snprintf(all + n, sizeof(all) - n, "%s", row);        \
    } while (0)
    DFX_COLD("z23", now - 1000, now - 950, now - 50, 50, 900, 0, 0, "tA1",
             "make -j28 z23", cwd_a);
    DFX_COLD("z23", now - 500, now - 300, now, 200, 300, 0, 1, "tA2",
             "make -j28 z23", cwd_a);
    DFX_COLD("z23", now - 900, now - 800, now - 300, 100, 500, 0, 0, "tB1",
             "make t-fast-exact ONLY=x", cwd_b);
    DFX_COLD("z23", now - 400, now - 390, now - 190, 10, 200, 0, 1, "tB2",
             "make t-fast-exact ONLY=x", cwd_b);
#undef DFX_COLD
    dfx_write(path, all);
}

static void dfx_proc_fixture(const char *dir)
{
    char sub[1024], path[1100];
    (void)snprintf(sub, sizeof(sub), "%s/pressure", dir);
    dfx_mkdirs(sub);
    (void)snprintf(path, sizeof(path), "%s/memory", sub);
    dfx_write(path, "some avg10=1.50 avg60=2.50 avg300=3.50 total=99\n"
                    "full avg10=0.00 avg60=0.00 avg300=0.00 total=1\n");
    (void)snprintf(path, sizeof(path), "%s/cpu", sub);
    dfx_write(path, "some avg10=0.10 avg60=0.20 avg300=0.30 total=5\n");
}

static void dfx_env(const char *jobs, const char *land, const char *att,
                    const char *proc)
{
    (void)setenv("ZCL_DEV_FACTORY_JOBS", jobs, 1);
    (void)setenv("ZCL_DEV_FACTORY_LAND_DIR", land, 1);
    (void)setenv("ZCL_DEV_FACTORY_ATTEMPTS", att, 1);
    (void)setenv("ZCL_DEV_FACTORY_PROC", proc, 1);
}

static void dfx_unenv(void)
{
    (void)unsetenv("ZCL_DEV_FACTORY_JOBS");
    (void)unsetenv("ZCL_DEV_FACTORY_LAND_DIR");
    (void)unsetenv("ZCL_DEV_FACTORY_ATTEMPTS");
    (void)unsetenv("ZCL_DEV_FACTORY_PROC");
}

static int dfx_case_failed_group_recency(const char *base, const char *jobs,
                                         const char *land, const char *att,
                                         const char *proc, long now)
{
    int failures = 0;
    struct dfx_call c;
    TEST("factory: failed group recency and exact pass evidence") {
        char wt[700], root[700], dir[800], path[900], jobs_recency[700];
        char cwd_diag[700], cwd_target[700];
        char text[4096], newest[32], older[32];
        const char *units[] = {"devbuild-100-1.scope", "devbuild-100-2.scope",
                               "devbuild-100-3.scope", "devbuild-100-4.scope",
                               "devbuild-100-5.scope", "devbuild-100-0.scope",
                               "devbuild-100-6.scope"};
        const char *suites[] = {"dddddddddddddddddddddddddddddddd",
                                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                                "ffffffffffffffffffffffffffffffff",
                                "00000000000000000000000000000000",
                                "cccccccccccccccccccccccccccccccc",
                                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                                "cccccccccccccccccccccccccccccccc"};
        const char *groups[] = {"[\"test_shared\"]",
                                "[\"test_shared\",\"test_other\",\"spec_wallet_dashboard\",\"test_test_fdt\"]",
                                "[\"test_shared\",\"test_missing\"]",
                                "[\"test_shared\",\"test_overflow\"]",
                                "[\"test_shared\"]", "[\"test_shared\"]",
                                "[\"test_shared\"]"};
        const int verdict_counts[] = {1, 4, 2, 2, 1, 1, 1};
        (void)snprintf(wt, sizeof(wt), "%s/wt_recency", base);
        (void)snprintf(cwd_diag, sizeof(cwd_diag), "%s/cwd --diagnostic-once", wt);
        (void)snprintf(cwd_target, sizeof(cwd_target), "%s/cwd t-fast-exact", wt);
        (void)snprintf(root, sizeof(root), "%s/recency-verdicts", base);
        (void)snprintf(jobs_recency, sizeof(jobs_recency), "%s/jobs_recency.jsonl",
                       base);
        (void)snprintf(newest, sizeof(newest), "%ld", now - 20);
        (void)snprintf(older, sizeof(older), "%ld", now - 40);
        const char *ended[] = {newest, older, NULL, "1e100", newest, newest, newest};
        FILE *fp = fopen(jobs_recency, "w");
        ASSERT(fp != NULL);
        for (int i = 0; i < 7; i++) {
            (void)snprintf(dir, sizeof(dir), "%s/%s", root, units[i]);
            dfx_mkdirs(dir);
            /* Reverse lexical suite creation and interleaved unit ties
             * must not make the retained receipt depend on iteration order. */
            for (int k = 0; k <= (i == 5); k++) {
                const char *suite = k ? "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" : suites[i];
                (void)snprintf(path, sizeof(path), "%s/%s.json", dir, suite);
                (void)snprintf(text, sizeof(text),
                    "{\"schema\":\"zcl.test_verdict.v1\",\"unit\":\"%s\",\"suite\":\"%s\",\"groups_total\":4,\"groups_ran\":%d,\"groups_cached\":0,\"groups_failed\":%d,\"failed_groups_truncated\":false,\"failed_groups\":%s}\n",
                    units[i], suite, verdict_counts[i], verdict_counts[i],
                    groups[i]);
                dfx_write(path, text);
                ASSERT(chmod(path, 0600) == 0);
            }
            int n = snprintf(text, sizeof(text),
                "{\"project\":\"z23\",\"cwd\":\"%s\",\"queued\":%ld,\"rc\":2,\"cmd\":\"make t-fast\",\"unit\":\"%s\",\"verdict_root\":\"%s\"%s%s}\n",
                wt, now - 40 + i, units[i], root,
                ended[i] ? ",\"ended\":" : "", ended[i] ? ended[i] : "");
            ASSERT(n > 0 && (size_t)n < sizeof(text));
            ASSERT(fputs(text, fp) >= 0);
        }
        dfx_job_line(text, sizeof(text), "z23", now - 15, now - 14, now - 10,
                     1, 4, 1, 0, "p1", "make t-fast-exact ONLY=shared",
                     cwd_diag);
        ASSERT(fputs(text, fp) >= 0);
        dfx_job_line(text, sizeof(text), "z23", now - 55, now - 54, now - 50,
                     1, 4, 1, 0, "p2", "make t-fast-exact ONLY=other", wt);
        ASSERT(fputs(text, fp) >= 0);
        dfx_job_line(text, sizeof(text), "z23", now - 15, now - 14, now - 10,
                     1, 4, 1, 0, "p3", "make t-fast-exact ONLY=test_missing", wt);
        ASSERT(fputs(text, fp) >= 0);
        dfx_job_line(text, sizeof(text), "z23", now - 15, now - 14, now - 10,
                     1, 4, 1, 0, "p4",
                     "make t-fast-exact ONLY=overflow T_FAST_EXACT_ARGS=--diagnostic-once", wt);
        ASSERT(fputs(text, fp) >= 0);
        dfx_job_line(text, sizeof(text), "z23", now - 15, now - 14, now - 10,
                     1, 4, 1, 0, "p5", "make t-fast ONLY=overflow",
                     cwd_target);
        ASSERT(fputs(text, fp) >= 0);
        dfx_job_line(text, sizeof(text), "z23", now - 15, now - 14, now - 10,
                     1, 4, 1, 0, "p6",
                     "make t-fast-exact ONLY=spec_wallet_dashboard", wt);
        ASSERT(fputs(text, fp) >= 0);
        dfx_job_line(text, sizeof(text), "z23", now - 15, now - 14, now - 10,
                     1, 4, 1, 0, "p7", "make t-fast-exact ONLY=test_fdt", wt);
        ASSERT(fputs(text, fp) >= 0);
        ASSERT(fclose(fp) == 0);
        (void)setenv("ZCL_DEV_FACTORY_VERDICTS", root, 1);
        (void)setenv("ZCL_DEV_FACTORY_JOBS", jobs_recency, 1);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        const struct json_value *rows = dfx_at(&c, "jobs.failed_groups");
        const char *names[] = {"test_shared", "spec_wallet_dashboard",
                               "test_missing", "test_other", "test_overflow",
                               "test_test_fdt"};
        const int64_t counts[] = {7, 1, 1, 1, 1, 1};
        const int64_t ends[] = {now - 20, now - 40, 0, now - 40, 0, now - 40};
        const int64_t passes[] = {now - 10, now - 10, now - 10, now - 50, 0,
                                  now - 10};
        const bool passed_after[] = {true, true, false, false, false, true};
        const char *ref_units[] = {units[5], units[1], NULL, units[1], NULL, units[1]};
        const char *ref_suites[] = {"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", suites[1],
                                    NULL, suites[1], NULL, suites[1]};
        ASSERT_EQ((int)json_size(rows), 6);
        for (size_t i = 0; i < 6; i++) {
            const struct json_value *row = json_at(rows, i);
            ASSERT_STR_EQ(json_get_str(json_get(row, "group")), names[i]);
            ASSERT_EQ(json_get_int(json_get(row, "n")), counts[i]);
            ASSERT(json_get(row, "last_ended_unix") != NULL);
            ASSERT_EQ(json_get_int(json_get(row, "last_ended_unix")), ends[i]);
            if (ends[i] > 0) {
                ASSERT_STR_EQ(json_get_str(json_get(row, "last_failure_unit")), ref_units[i]);
                ASSERT_STR_EQ(json_get_str(json_get(row, "last_failure_suite")), ref_suites[i]);
            } else {
                ASSERT(json_get(row, "last_failure_unit") == NULL);
                ASSERT(json_get(row, "last_failure_suite") == NULL);
            }
            ASSERT_EQ(json_get_int(json_get(row, "last_passed_unix")), passes[i]);
            ASSERT(json_get(row, "passed_after_failure") != NULL);
            ASSERT(json_get_bool(json_get(row, "passed_after_failure")) ==
                   passed_after[i]);
        }
        dfx_end(&c);
        (void)unsetenv("ZCL_DEV_FACTORY_VERDICTS");
        dfx_env(jobs, land, att, proc);
        PASS();
    }
_test_next:;
    return failures;
}

static int dfx_case_capability_details(const char *base, const char *jobs,
                                       const char *land, const char *att,
                                       const char *proc, long now)
{
    int failures = 0;
    struct dfx_call c;
    TEST("factory: capability outcomes group by the retained source reach") {
        char dir[700], one[800], two[800], missing[800], outcomes[800];
        char timestamp[40], all[8192];
        const char *detail =
            "FAIL check-capability-closure: z23-lint: cannot open raw_user.c";
        (void)snprintf(dir, sizeof(dir), "%s/land-capability", base);
        (void)snprintf(one, sizeof(one), "%s/one.log", dir);
        (void)snprintf(two, sizeof(two), "%s/two.log", dir);
        (void)snprintf(missing, sizeof(missing), "%s/missing.log", dir);
        (void)snprintf(outcomes, sizeof(outcomes), "%s/outcomes.jsonl", dir);
        dfx_mkdirs(dir);
        dfx_write(one,
            "z23-lint: cannot open raw_user.c: Permission denied\n"
            "== selftest: PASS ==\n"
            "check_capability_closure: VIOLATION - undeclared reach: tools/command/native_fleet_objectives_read.c uses CAP_FS_READ\n");
        dfx_write(two,
            "z23-lint: cannot open raw_user.c: Permission denied\n"
            "== selftest: PASS ==\n"
            "check_capability_closure: VIOLATION - undeclared reach: tools/command/native_fleet_objectives_read.c uses CAP_FS_WRITE\n");
        dfx_iso(now - DFX_HOUR, timestamp, sizeof(timestamp));
        int n = snprintf(all, sizeof(all),
            "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":1,\"dimension\":\"lint\",\"detail\":\"%s\",\"log_path\":\"%s\"}\n"
            "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":2,\"dimension\":\"lint\",\"detail\":\"%s\",\"log_path\":\"%s\"}\n"
            "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":3,\"dimension\":\"lint\",\"detail\":\"%s\",\"log_path\":\"%s\"}\n"
            "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":4,\"dimension\":\"lint\",\"detail\":\"check-capability-closure evidence unavailable\",\"log_path\":\"%s\"}\n",
            timestamp, detail, one, timestamp, detail, two, timestamp, detail, one,
            timestamp, missing);
        ASSERT(n > 0 && (size_t)n < sizeof(all));
        dfx_write(outcomes, all);
        (void)setenv("ZCL_DEV_FACTORY_LAND_DIR", dir, 1);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "land_outcomes.counts.failed"), 4);
        const struct json_value *top = dfx_at(&c, "land_outcomes.top_non_landed");
        ASSERT(top && top->type == JSON_ARR);
        ASSERT_EQ((int)json_size(top), 3);
        const char *details[] = {"capability:tools/command/native_fleet_objectives_read.c:CAP_FS_READ",
                                 "capability:tools/command/native_fleet_objectives_read.c:CAP_FS_WRITE",
                                 "check-capability-closure evidence unavailable"};
        const int64_t counts[] = {2, 1, 1};
        for (size_t i = 0; i < 3; i++) {
            const struct json_value *row = json_at(top, i);
            ASSERT_STR_EQ(json_get_str(json_get(row, "detail")), details[i]);
            ASSERT_EQ(json_get_int(json_get(row, "n")), counts[i]);
        }
        dfx_end(&c);
        dfx_env(jobs, land, att, proc);
        PASS();
    }
_test_next:;
    return failures;
}

static int dfx_case_dispatch_cpu(const char *base, const char *jobs,
                                 const char *land, const char *proc)
{
    int failures = 0;
    char attempts[640], logs[800], path[900];
    struct dfx_call c;
    TEST("factory: opt-in dispatch CPU is sampled and refuses invalid input") {
        (void)snprintf(attempts, sizeof(attempts), "%s/cpu-attempts", base);
        (void)snprintf(logs, sizeof(logs), "%s/recent/logs", attempts);
        dfx_mkdirs(logs);
        (void)snprintf(path, sizeof(path), "%s/dispatch-timing.log", logs);
        dfx_write(path,
            "dispatch_wall_ms=7 rc=0 local_children_user_us=10 local_children_system_us=20 local_self_user_us=3 local_self_system_us=4 source=a.c output=build/test-obj/epochs/x/a.o\n"
            "dispatch_wall_ms=2 rc=0 source=old.c output=build/dev-obj/epochs/x/old.o\n"
            "dispatch_wall_ms=1 rc=0 local_children_user_us=unknown local_children_system_us=1 local_self_user_us=2 local_self_system_us=3 source=u.c output=build/node-obj/epochs/x/u.o\n"
            "dispatch_wall_ms=1 rc=0 local_children_user_us=1 local_children_user_us=2 local_children_system_us=1 local_self_user_us=1 local_self_system_us=1 source=dup.c output=build/test-obj/epochs/x/d.o\n"
            "dispatch_wall_ms=1 rc=0 local_children_user_us=9223372036854775808 local_children_system_us=0 local_self_user_us=0 local_self_system_us=0 source=overflow.c output=build/test-obj/epochs/x/o.o\n");
        FILE *extra = fopen(path, "a");
        ASSERT(extra != NULL);
        char long_source[601]; memset(long_source, 'q', sizeof(long_source) - 1); long_source[600] = 0;
        for (int i = 0; i < 6; i++)
            ASSERT(fprintf(extra, "dispatch_wall_ms=1 rc=0 local_children_user_us=%d local_children_system_us=0 local_self_user_us=0 local_self_system_us=0 source=%s output=build/other/o.o\n", 100 + i, i == 5 ? long_source : "short.c") > 0);
        ASSERT(fclose(extra) == 0);
        dfx_env(jobs, land, attempts, proc);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c) && dfx_at(&c, "dispatch_cpu") == NULL);
        dfx_end(&c);
        dfx_begin(&c);
        ASSERT(json_push_kv_bool(&c.input, "dispatch_cpu", false));
        zcl_native_handle_dev_factory(&c.request, &c.reply);
        ASSERT(dfx_ok(&c) && dfx_at(&c, "dispatch_cpu") == NULL);
        dfx_end(&c);
        dfx_begin(&c);
        ASSERT(json_push_kv_bool(&c.input, "dispatch_cpu", true));
        zcl_native_handle_dev_factory(&c.request, &c.reply);
        ASSERT(dfx_ok(&c));
        ASSERT(dfx_str_is(&c, "dispatch_cpu.status", "ok"));
        ASSERT(dfx_bool_is(&c, "dispatch_cpu.sampled_complete", false));
        ASSERT_EQ((int)dfx_num(&c, "dispatch_cpu.profiles.test.known_rows"), 1);
        ASSERT_EQ((int)dfx_num(&c, "dispatch_cpu.profiles.test.local_child_us"), 30);
        ASSERT_EQ((int)dfx_num(&c, "dispatch_cpu.profiles.test.local_self_us"), 7);
        ASSERT(dfx_is_null(&c, "dispatch_cpu.profiles.dev.local_child_us"));
        ASSERT_EQ((int)dfx_num(&c, "dispatch_cpu.malformed_rows"), 2);
        ASSERT_EQ((int)dfx_num(&c, "dispatch_cpu.unknown_rows"), 2);
        ASSERT_EQ((int)dfx_num(&c, "dispatch_cpu.profiles.node.local_self_us"), 5);
        ASSERT(dfx_is_null(&c, "dispatch_cpu.profiles.node.local_child_us"));
        const struct json_value *top = dfx_at(&c, "dispatch_cpu.top");
        ASSERT(top && json_size(top) == 5);
        ASSERT_EQ(json_get_int(json_get(json_at(top, 0), "local_cpu_us")), 105);
        ASSERT(json_get_bool(json_get(json_at(top, 0), "source_truncated")));
        ASSERT_EQ(strlen(json_get_str(json_get(json_at(top, 0), "source"))), 512);
        ASSERT_EQ(json_get_int(json_get(json_at(top, 0), "line")), 11);
        dfx_end(&c);
        dfx_begin(&c);
        ASSERT(json_push_kv_str(&c.input, "dispatch_cpu", "true"));
        zcl_native_handle_dev_factory(&c.request, &c.reply);
        ASSERT(!dfx_ok(&c));
        ASSERT_STR_EQ(c.reply.error.code, "INVALID_INPUT");
        dfx_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static bool dfx_dispatch_status(const char *want)
{
    struct dfx_call c;
    dfx_begin(&c);
    bool ok = json_push_kv_bool(&c.input, "dispatch_cpu", true);
    zcl_native_handle_dev_factory(&c.request, &c.reply);
    ok = ok && dfx_ok(&c) && dfx_str_is(&c, "dispatch_cpu.status", want) &&
        dfx_bool_is(&c, "dispatch_cpu.sampled_complete", false);
    dfx_end(&c);
    return ok;
}

static int dfx_case_dispatch_sources(const char *base, const char *jobs,
                                     const char *land, const char *proc)
{
    int failures = 0;
    char attempts[640], logs[800], path[900];
    TEST("factory: dispatch input refuses hostile and oversized files") {
        (void)snprintf(attempts, sizeof(attempts), "%s/cpu-hostile", base);
        (void)snprintf(logs, sizeof(logs), "%s/a/logs", attempts);
        dfx_mkdirs(logs);
        (void)snprintf(path, sizeof(path), "%s/dispatch-timing.log", logs);
        dfx_env(jobs, land, attempts, proc);
        ASSERT(dfx_dispatch_status("missing"));
        ASSERT(symlink("absent", path) == 0);
        ASSERT(dfx_dispatch_status("refused"));
        ASSERT(unlink(path) == 0);
        ASSERT(mkfifo(path, 0600) == 0);
        ASSERT(dfx_dispatch_status("refused"));
        ASSERT(unlink(path) == 0);
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        ASSERT(fd >= 0);
        ASSERT(ftruncate(fd, 8 * 1024 * 1024 + 1) == 0);
        ASSERT(close(fd) == 0);
        ASSERT(dfx_dispatch_status("refused_oversize"));
        ASSERT(unlink(path) == 0);
        dfx_write(path, "dispatch_wall_ms=1 rc=0 source=broken");
        ASSERT(dfx_dispatch_status("truncated"));
        PASS();
    }
_test_next:;
    return failures;
}

static int dfx_case_dispatch_latest(const char *base, const char *jobs,
                                    const char *land, const char *proc)
{
    int failures = 0;
    char attempts[640], logs[800], a[900], b[900];
    struct dfx_call c;
    TEST("factory: dispatch selects latest observed log deterministically") {
        (void)snprintf(attempts, sizeof(attempts), "%s/cpu-latest", base);
        (void)snprintf(logs, sizeof(logs), "%s/a/logs", attempts); dfx_mkdirs(logs);
        (void)snprintf(a, sizeof(a), "%s/dispatch-timing.log", logs); dfx_write(a, "# a\n");
        (void)snprintf(logs, sizeof(logs), "%s/b/logs", attempts); dfx_mkdirs(logs);
        (void)snprintf(b, sizeof(b), "%s/dispatch-timing.log", logs); dfx_write(b, "# b\n");
        struct timeval tv[2]; ASSERT(gettimeofday(&tv[0], NULL) == 0); tv[1] = tv[0];
        ASSERT(utimes(a, tv) == 0 && utimes(b, tv) == 0);
        dfx_env(jobs, land, attempts, proc); dfx_begin(&c);
        ASSERT(json_push_kv_bool(&c.input, "dispatch_cpu", true));
        zcl_native_handle_dev_factory(&c.request, &c.reply);
        ASSERT(dfx_ok(&c) && dfx_str_is(&c, "dispatch_cpu.status", "ok"));
        ASSERT(dfx_str_is(&c, "dispatch_cpu.attempt", "b"));
        ASSERT(dfx_bool_is(&c, "dispatch_cpu.sampled_complete", false));
        ASSERT(dfx_is_null(&c, "dispatch_cpu.local_child_us"));
        dfx_end(&c); PASS();
    }
_test_next:;
    return failures;
}

static int dfx_case_malformed_cpu(const char *base, const char *jobs,
                                  const char *land, const char *att,
                                  const char *proc)
{
    int failures = 0;
    struct dfx_call c;
    TEST("factory: MALFORMED CPU counters are unknown") {
        char dir[700];
        const struct json_value *by;
        (void)snprintf(dir, sizeof(dir), "%s/cpu_malformed", base);
        dfx_attempt(dir, "known", "step=test\nproof_cpu_self_ms=600000\n"
                    "proof_cpu_children_ms=3000000\n",
                    "test_selection=exact\n", 0);
        dfx_attempt(dir, "negative", "step=test\nproof_cpu_self_ms=-1\n"
                    "proof_cpu_children_ms=7200000\n",
                    "test_selection=exact\n", 0);
        dfx_attempt(dir, "fraction", "step=test\nproof_cpu_self_ms=1.5\n"
                    "proof_cpu_children_ms=100\n",
                    "test_selection=universal reason=malformed\n", 0);
        dfx_env(jobs, land, dir, proc);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        by = dfx_at(&c, "proof_attempts.by_selection");
        ASSERT(by && json_size(by) == 2);
        for (size_t i = 0; i < json_size(by); i++) {
            const struct json_value *row = json_at(by, i);
            const struct json_value *unknown = json_get(row, "cpu_unknown_attempts");
            const char *key = json_get_str(json_get(row, "key"));
            ASSERT(key != NULL);
            ASSERT(unknown && unknown->type == JSON_INT);
            ASSERT_EQ((int)json_get_int(unknown), 1);
            ASSERT_STR_EQ(json_get_str(json_get(row, "cpu_scope")), "self+children");
            if (strcmp(key, "exact") == 0) {
                ASSERT_EQ((int)json_get_int(json_get(row, "n")), 2);
                ASSERT(json_get_real(json_get(row, "avg_cpu_h")) > 0.99);
                ASSERT(json_get_real(json_get(row, "avg_cpu_h")) < 1.01);
            } else {
                ASSERT_STR_EQ(key, "universal:malformed");
                ASSERT_EQ((int)json_get_int(json_get(row, "n")), 1);
                ASSERT(json_get(row, "avg_cpu_h") &&
                       json_get(row, "avg_cpu_h")->type == JSON_NULL);
            }
        }
        dfx_end(&c);
        dfx_env(jobs, land, att, proc);
        PASS();
    }

    TEST("factory: malformed duplicate CPU counter stays unknown") {
        char dir[700];
        const struct json_value *by, *row, *unknown;
        (void)snprintf(dir, sizeof(dir), "%s/cpu_duplicate", base);
        dfx_attempt(dir, "known", "step=test proof_cpu_self_ms=600000 "
                    "proof_cpu_children_ms=3000000\n",
                    "test_selection=exact\n", 0);
        dfx_attempt(dir, "duplicate", "step=test proof_cpu_self_ms=bad "
                    "proof_cpu_self_ms=0 proof_cpu_children_ms=0\n",
                    "test_selection=exact\n", 0);
        dfx_env(jobs, land, dir, proc);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        by = dfx_at(&c, "proof_attempts.by_selection");
        ASSERT(by && json_size(by) == 1);
        row = json_at(by, 0);
        ASSERT_EQ((int)json_get_int(json_get(row, "n")), 2);
        unknown = json_get(row, "cpu_unknown_attempts");
        ASSERT(unknown && unknown->type == JSON_INT);
        ASSERT_EQ((int)json_get_int(unknown), 1);
        ASSERT(json_get_real(json_get(row, "avg_cpu_h")) > 0.99);
        ASSERT(json_get_real(json_get(row, "avg_cpu_h")) < 1.01);
        dfx_end(&c);
        dfx_env(jobs, land, att, proc);
        PASS();
    }

_test_next:;
    return failures;
}

int test_dev_factory(void);
int test_dev_factory(void)
{
    int failures = 0;
    char base[512], jobs[640], land[640], att[640], proc[640], path[800];
    struct dfx_call c;
    long now = (long)time(NULL);

    test_make_tmpdir(base, sizeof(base), "dev_factory", "t");
    (void)snprintf(jobs, sizeof(jobs), "%s/jobs.jsonl", base);
    (void)snprintf(land, sizeof(land), "%s/land", base);
    (void)snprintf(att, sizeof(att), "%s/.cache/zcl-dev-proof/attempts", base);
    (void)snprintf(proc, sizeof(proc), "%s/proc", base);
    dfx_mkdirs(land);
    (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", land);
    dfx_jobs_fixture(jobs, now);
    dfx_outcomes_fixture(path, now);
    bool attempts_ok = dfx_attempts_fixture(base, att);
    dfx_proc_fixture(proc);
    dfx_env(jobs, land, att, proc);

    TEST("factory: rejects hours outside 1..720") {
        dfx_run(&c, 0);
        ASSERT(!dfx_ok(&c));
        ASSERT_STR_EQ(c.reply.error.code, "INVALID_INPUT");
        dfx_end(&c);
        dfx_run(&c, 721);
        ASSERT(!dfx_ok(&c));
        ASSERT_STR_EQ(c.reply.error.code, "INVALID_INPUT");
        dfx_end(&c);
        PASS();
    }

    TEST("factory: job classes, percentiles and the window filter") {
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "hours"), 48);
        ASSERT_EQ((int)dfx_num(&c, "jobs.skipped_lines"), 1);
        ASSERT_EQ((int)dfx_num(&c, "jobs.total"), 8);
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.land.n"), 2);
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.land.failed"), 1);
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.lint.n"), 2);
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.lint.failed"), 1);
        ASSERT(dfx_near(&c, "jobs.classes.lint.wait_p50_s", 10));
        ASSERT(dfx_near(&c, "jobs.classes.lint.wait_p95_s", 30));
        ASSERT(dfx_near(&c, "jobs.classes.lint.run_p50_s", 100));
        ASSERT(dfx_near(&c, "jobs.classes.lint.run_sum_s", 200));
        ASSERT(dfx_near(&c, "jobs.classes.lint.cpu_sum_s", 20));
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.build.n"), 1);
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.t_fast.n"), 1);
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.other.n"), 2);
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.prepare.n"), 0);
        dfx_end(&c);
        PASS();
    }

    TEST("factory: duplicates, lander and lane busy, lane lint") {
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.duplicates"), 1);
        ASSERT(dfx_near(&c, "jobs.lander_busy_pct",
                        2600.0 * 100.0 / (48.0 * DFX_HOUR)));
        /* 1800 + 1400 + 100 + 100 + 100 + 100 (the t-fast job clipped) */
        ASSERT(dfx_near(&c, "jobs.lanes_busy_pct",
                        3600.0 * 100.0 / (3.0 * 48.0 * DFX_HOUR)));
        ASSERT_EQ((int)dfx_num(&c, "jobs.lane_lint.n"), 2);
        ASSERT_EQ((int)dfx_num(&c, "jobs.lane_lint.failed"), 1);
        dfx_end(&c);
        PASS();
    }

    TEST("factory: a shorter window drops the older jobs") {
        dfx_run(&c, 1);
        ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.land.n"), 1);
        dfx_end(&c);
        PASS();
    }

    TEST("factory: land outcomes counts and top non-landed details") {
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.failure_count", 2));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.retry_count", 3));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.attempts_omitted", 2));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.claim_to_publication.mean_us", 100));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.attempt.observed_count", 2));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.attempt.missing_count", 6));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.context.p50_us", 30));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.context.p95_us", 40));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.context.mean_us", 30));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.review.mean_us", 65));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.review.missing_count", 3));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.input_tokens.observed_count", 2));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.input_tokens.p50", 10));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.input_tokens.p95", 20));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.input_tokens.mean", 10));
        ASSERT(dfx_is_null(&c, "land_outcomes.lifecycle.output_tokens.mean"));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.inference.missing_count", 5));
        ASSERT(dfx_is_null(&c, "land_outcomes.lifecycle.inference.p50_us"));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_test.mean_us", 120000000));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_cpu.total_cpu_us", 3600000000.0));
        ASSERT_EQ((int)dfx_num(&c, "land_outcomes.counts.landed"), 2);
        ASSERT_EQ((int)dfx_num(&c, "land_outcomes.counts.failed"), 1);
        ASSERT_EQ((int)dfx_num(&c, "land_outcomes.counts.conflict"), 1);
        ASSERT_EQ((int)dfx_num(&c, "land_outcomes.counts.cancelled"), 1);
        ASSERT_EQ((int)dfx_num(&c, "land_outcomes.skipped_lines"), 1);
        {
            const struct json_value *top =
                dfx_at(&c, "land_outcomes.top_non_landed");
            ASSERT(top && top->type == JSON_ARR);
            ASSERT_EQ((int)json_size(top), 2);
            ASSERT_STR_EQ(json_get_str(json_get(json_at(top, 0), "detail")),
                          "boom");
            ASSERT_EQ((int)json_get_int(json_get(json_at(top, 0), "n")), 2);
        }
        dfx_end(&c);
        PASS();
    }

    TEST("factory: long task links disjoint retained histories in one window") {
        char ts[64], rows[4096], task[1025];
        memset(task, 'x', sizeof(task) - 1);
        task[sizeof(task) - 1] = '\0';
        dfx_iso(now - DFX_HOUR, ts, sizeof(ts));
        (void)snprintf(rows, sizeof(rows),
            "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":7,\"lifecycle\":{"
            "\"task_id\":\"%s\",\"first_submitted_unix_us\":10,\"attempt_id\":\"7.4\","
            "\"retry_count\":3,\"attempts_omitted\":3}}\n"
            "{\"ts\":\"%s\",\"state\":\"landed\",\"seq\":8,\"lifecycle\":{"
            "\"task_id\":\"%s\",\"first_submitted_unix_us\":10,\"attempt_id\":\"8.2\","
            "\"retry_count\":5,\"attempts_omitted\":4,\"attempts\":[{\"attempt_id\":\"8.1\"}]}}\n",
            ts, task, ts, task);
        (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", land);
        dfx_write(path, rows);
        dfx_run(&c, 48);
        dfx_outcomes_fixture(path, now);
        ASSERT(dfx_ok(&c));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.failure_count", 1));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.publication_count", 1));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.retry_count", 5));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.attempts_omitted", 3));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.attempt.missing_count", 6));
        dfx_end(&c);
        PASS();
    }

    TEST("factory: missing tasks and submission-shaped attempt IDs stay independent") {
        char ts[64], rows[1024];
        dfx_iso(now - DFX_HOUR, ts, sizeof(ts));
        /* The second attempt spells the submission key for task "one". */
        (void)snprintf(rows, sizeof(rows),
            "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":1,\"lifecycle\":{"
            "\"task_id\":\"one\",\"attempt_id\":\"1.2\",\"first_submitted_unix_us\":10,\"retry_count\":1}}\n"
            "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":2,\"lifecycle\":{"
            "\"attempt_id\":\"@10:6f70f27e13fc073a2541cd1e8b38ba9dbd5ec6de7bfeb24328534c417697381f\","
            "\"first_submitted_unix_us\":10,\"retry_count\":1}}\n"
            "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":3,\"lifecycle\":{"
            "\"task_id\":\"\",\"attempt_id\":\"3.2\",\"first_submitted_unix_us\":10,\"retry_count\":1}}\n",
            ts, ts, ts);
        (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", land);
        dfx_write(path, rows);
        dfx_run(&c, 48);
        dfx_outcomes_fixture(path, now);
        ASSERT(dfx_ok(&c));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.retry_count", 3));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.attempt.missing_count", 6));
        dfx_end(&c);
        PASS();
    }

    TEST("factory: one proof directory cannot supply multiple distinct attempts") {
        char ts[64], rows[1024];
        dfx_iso(now - DFX_HOUR, ts, sizeof(ts));
        (void)snprintf(rows, sizeof(rows),
            "{\"ts\":\"%s\",\"state\":\"landed\",\"seq\":9,\"lifecycle\":{"
            "\"attempt_id\":\"9.3\",\"proof_attempt_id\":\"" DFX_PROOF_ID "\","
            "\"retry_count\":2,\"attempts\":["
            "{\"attempt_id\":\"9.1\",\"proof_attempt_id\":\"" DFX_PROOF_ID "\"},"
            "{\"attempt_id\":\"9.2\",\"proof_attempt_id\":\"" DFX_PROOF_ID "\"}]}}\n", ts);
        (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", land);
        dfx_write(path, rows);
        dfx_run(&c, 48);
        dfx_outcomes_fixture(path, now);
        ASSERT(dfx_ok(&c));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_test.observed_count", 0));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_test.missing_count", 3));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_cpu.observed_count", 0));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_cpu.missing_count", 3));
        dfx_end(&c);
        PASS();
    }

    TEST("factory: resubmission counts carried attempts and proofs once") {
        char ts[64], rows[2048];
        dfx_iso(now - DFX_HOUR, ts, sizeof(ts));
        (void)snprintf(rows, sizeof(rows),
            "{\"ts\":\"%s\",\"state\":\"failed\",\"seq\":7,\"lifecycle\":{"
            "\"task_id\":\"retry\",\"attempt_id\":\"7.4\",\"retry_count\":3,\"attempts_omitted\":2,"
            "\"attempts\":[{\"attempt_id\":\"7.3\",\"attempt_started_unix_us\":10,\"attempt_finished_unix_us\":20}],"
            "\"attempt_started_unix_us\":30,\"attempt_finished_unix_us\":40,"
            "\"proof_attempt_id\":\"" DFX_PROOF_ID "\"}}\n"
            "{\"ts\":\"%s\",\"state\":\"landed\",\"seq\":8,\"lifecycle\":{"
            "\"task_id\":\"retry\",\"attempt_id\":\"8.1\",\"previous_attempt_id\":\"7.4\","
            "\"retry_count\":4,\"attempts_omitted\":3,\"attempts\":[{\"attempt_id\":\"7.4\","
            "\"attempt_started_unix_us\":30,\"attempt_finished_unix_us\":40,"
            "\"proof_attempt_id\":\"" DFX_PROOF_ID "\"}],"
            "\"attempt_started_unix_us\":50,\"attempt_finished_unix_us\":60}}\n", ts, ts);
        (void)snprintf(path, sizeof(path), "%s/outcomes.jsonl", land);
        dfx_write(path, rows);
        dfx_run(&c, 48);
        dfx_outcomes_fixture(path, now);
        ASSERT(dfx_ok(&c));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.failure_count", 1));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.publication_count", 1));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.retry_count", 4));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.attempts_omitted", 2));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.attempt.observed_count", 3));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.attempt.missing_count", 2));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_test.observed_count", 1));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_test.missing_count", 4));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_cpu.observed_count", 1));
        dfx_end(&c);
        PASS();
    }

    TEST("factory: outcome joins an older proof without counting it in the window") {
        (void)snprintf(path, sizeof(path), "%s/" DFX_NAME_40A "-" DFX_NAME_40B ".s1", att);
        dfx_age(path, 49 * DFX_HOUR);
        dfx_run(&c, 48);
        dfx_age(path, 60);
        ASSERT(dfx_ok(&c));
        ASSERT(dfx_near(&c, "proof_attempts.attempts", 6));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_test.observed_count", 1));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_test.mean_us", 120000000));
        ASSERT(dfx_near(&c, "land_outcomes.lifecycle.proof_cpu.total_cpu_us", 3600000000.0));
        dfx_end(&c);
        PASS();
    }

    TEST("factory: attempts split short refusals from real proofs") {
        ASSERT(attempts_ok);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "proof_attempts.attempts"), 7);
        ASSERT_EQ((int)dfx_num(&c, "proof_attempts.short_refusals"), 1);
        ASSERT_EQ((int)dfx_num(&c, "proof_attempts.real"), 2);
        ASSERT_EQ((int)dfx_num(&c, "proof_attempts.unclassified"), 4);
        ASSERT_EQ((int)dfx_num(&c, "proof_attempts.superseded"), 1);
        ASSERT_EQ((int)dfx_num(&c, "proof_attempts.lock_wait_ms.max"), 7000);
        ASSERT_EQ((int)dfx_num(&c, "proof_attempts.lock_wait_ms.sum"), 16000);
        dfx_end(&c);
        PASS();
    }

    TEST("factory: attempts group by exact and universal:reason") {
        const struct json_value *by;
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        by = dfx_at(&c, "proof_attempts.by_selection");
        ASSERT(by && by->type == JSON_ARR);
        ASSERT_EQ((int)json_size(by), 2);
        for (size_t i = 0; i < json_size(by); i++) {
            const struct json_value *row = json_at(by, i);
            const char *key = json_get_str(json_get(row, "key"));
            ASSERT(key != NULL);
            ASSERT_EQ((int)json_get_int(json_get(row, "n")), 1);
            ASSERT(strcmp(key, "exact") == 0 ||
                   strcmp(key, "universal:header_change") == 0);
            ASSERT(json_get_real(json_get(row, "avg_test_s")) > 119.99);
            ASSERT(json_get_real(json_get(row, "avg_test_s")) < 120.01);
            ASSERT(json_get_real(json_get(row, "avg_cpu_h")) > 0.99);
            ASSERT(json_get_real(json_get(row, "avg_cpu_h")) < 1.01);
            ASSERT_EQ((int)json_get_int(json_get(row, "cpu_unknown_attempts")), 0);
            ASSERT_STR_EQ(json_get_str(json_get(row, "cpu_scope")), "self+children");
        }
        dfx_end(&c);
        PASS();
    }

    TEST("factory: UNKNOWN CPU attempt is excluded from the mean") {
        char dir[700];
        const struct json_value *by, *row, *unknown;
        (void)snprintf(dir, sizeof(dir), "%s/cpu_missing", base);
        dfx_attempt(dir, "known", "step=test\nproof_cpu_self_ms=600000\n"
                    "proof_cpu_children_ms=3000000\n",
                    "test_selection=exact\n", 0);
        dfx_attempt(dir, "missing", "step=test\nproof_cpu_children_ms=7200000\n",
                    "test_selection=exact\n", 0);
        dfx_env(jobs, land, dir, proc);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        by = dfx_at(&c, "proof_attempts.by_selection");
        ASSERT(by && json_size(by) == 1);
        row = json_at(by, 0);
        ASSERT_EQ((int)json_get_int(json_get(row, "n")), 2);
        unknown = json_get(row, "cpu_unknown_attempts");
        ASSERT(unknown && unknown->type == JSON_INT);
        ASSERT_EQ((int)json_get_int(unknown), 1);
        ASSERT_STR_EQ(json_get_str(json_get(row, "cpu_scope")), "self+children");
        ASSERT(json_get(row, "avg_cpu_h") &&
               json_get(row, "avg_cpu_h")->type == JSON_REAL);
        ASSERT(json_get_real(json_get(row, "avg_cpu_h")) > 0.99);
        ASSERT(json_get_real(json_get(row, "avg_cpu_h")) < 1.01);
        dfx_end(&c);
        dfx_env(jobs, land, att, proc);
        PASS();
    }

    TEST("factory: host pressure from the proc fixture, absent is null") {
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT(dfx_near(&c, "host.pressure.memory.avg10", 1.5));
        ASSERT(dfx_near(&c, "host.pressure.memory.avg60", 2.5));
        ASSERT(dfx_near(&c, "host.pressure.memory.avg300", 3.5));
        ASSERT(dfx_near(&c, "host.pressure.cpu.avg300", 0.3));
        ASSERT(dfx_is_null(&c, "host.pressure.io"));
        ASSERT(dfx_at(&c, "host.shm_used_bytes") != NULL);
        dfx_end(&c);
        PASS();
    }

    TEST("factory: absent sources report absent, not a failure") {
        char nowhere[700];
        (void)snprintf(nowhere, sizeof(nowhere), "%s/none", base);
        dfx_env(nowhere, nowhere, nowhere, nowhere);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT(dfx_str_is(&c, "jobs.source", "absent"));
        ASSERT(dfx_str_is(&c, "land_outcomes.source", "absent"));
        ASSERT(dfx_str_is(&c, "proof_attempts.source", "absent"));
        ASSERT(dfx_is_null(&c, "host.pressure.memory"));
        dfx_end(&c);
        dfx_env(jobs, land, att, proc);
        PASS();
    }

    TEST("factory: an oversized ledger line is counted, never truncated") {
        char j2[700];
        FILE *fp;
        (void)snprintf(j2, sizeof(j2), "%s/jobs_big.jsonl", base);
        fp = fopen(j2, "w");
        ASSERT(fp != NULL);
        (void)fputs("{\"project\":\"z23\",\"cmd\":\"", fp);
        for (int i = 0; i < 1100000; i++)
            (void)fputc('x', fp);
        (void)fputs("\"}\n", fp);
        (void)fclose(fp);
        (void)setenv("ZCL_DEV_FACTORY_JOBS", j2, 1);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.oversized_lines"), 1);
        ASSERT_EQ((int)dfx_num(&c, "jobs.total"), 0);
        dfx_end(&c);
        dfx_env(jobs, land, att, proc);
        PASS();
    }

    TEST("factory: immutable unit verdict survives a later passing suite") {
        char wt[700], root[700], dir[800], path[900], jobs_unit[700], text[2048];
        (void)snprintf(wt, sizeof(wt), "%s/wt_unit", base);
        (void)snprintf(root, sizeof(root), "%s/durable-verdicts", base);
        (void)snprintf(dir, sizeof(dir), "%s/devbuild-123-456.scope", root);
        (void)snprintf(path, sizeof(path), "%s/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json", dir);
        (void)snprintf(jobs_unit, sizeof(jobs_unit), "%s/jobs_unit.jsonl", base);
        dfx_mkdirs(dir);
        dfx_write(path, "{\"schema\":\"zcl.test_verdict.v1\",\"unit\":\"devbuild-123-456.scope\",\"suite\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"groups_total\":2,\"groups_ran\":1,\"groups_cached\":0,\"groups_failed\":1,\"failed_groups_truncated\":false,\"failed_groups\":[\"test_observed\"]}\n");
        ASSERT(chmod(path, 0600) == 0);
        (void)snprintf(path, sizeof(path), "%s/build", wt); dfx_mkdirs(path);
        (void)snprintf(path, sizeof(path), "%s/build/test-verdict.json", wt);
        dfx_write(path, "{\"failed_groups\":[]}\n");
        (void)snprintf(text, sizeof(text), "{\"project\":\"z23\",\"cwd\":\"%s\",\"queued\":%ld,\"ended\":%ld,\"rc\":2,\"cmd\":\"make t-fast\",\"unit\":\"devbuild-123-456.scope\",\"verdict_root\":\"%s\"}\n", wt, now - 10, now, root);
        dfx_write(jobs_unit, text);
        (void)setenv("ZCL_DEV_FACTORY_VERDICTS", root, 1);
        (void)setenv("ZCL_DEV_FACTORY_JOBS", jobs_unit, 1);
        dfx_run(&c, 48); ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 1);
        ASSERT_EQ((int)json_size(dfx_at(&c, "jobs.failed_groups")), 1);
        const struct json_value *failed_group =
            json_at(dfx_at(&c, "jobs.failed_groups"), 0);
        ASSERT_EQ(json_get_int(json_get(failed_group, "last_ended_unix")),
                  (int64_t)now);
        ASSERT_STR_EQ(json_get_str(json_get(failed_group, "last_failure_unit")),
                      "devbuild-123-456.scope");
        ASSERT_STR_EQ(json_get_str(json_get(failed_group, "last_failure_suite")),
                      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        dfx_end(&c);
        (void)setenv("ZCL_DEV_FACTORY_VERDICTS", wt, 1);
        dfx_run(&c, 48); ASSERT(dfx_ok(&c)); ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        (void)setenv("ZCL_DEV_FACTORY_VERDICTS", root, 1);
        /* A second valid suite contributes another observation. */
        (void)snprintf(path, sizeof(path), "%s/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json", dir);
        dfx_write(path, "{\"schema\":\"zcl.test_verdict.v1\",\"unit\":\"devbuild-123-456.scope\",\"suite\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"groups_total\":2,\"groups_ran\":1,\"groups_cached\":0,\"groups_failed\":1,\"failed_groups_truncated\":false,\"failed_groups\":[\"second\"]}\n");
        ASSERT(chmod(path, 0600) == 0);
        dfx_run(&c, 48); ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)json_size(dfx_at(&c, "jobs.failed_groups")), 2); dfx_end(&c);
        /* Wrong unit or contradictory count invalidates the whole join. */
        dfx_write(path, "{\"schema\":\"zcl.test_verdict.v1\",\"unit\":\"devbuild-7-8.scope\",\"suite\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"groups_total\":2,\"groups_ran\":1,\"groups_cached\":0,\"groups_failed\":1,\"failed_groups_truncated\":false,\"failed_groups\":[\"second\"]}\n");
        dfx_run(&c, 48); ASSERT(dfx_ok(&c)); ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        dfx_write(path, "{\"schema\":\"zcl.test_verdict.v1\",\"unit\":\"devbuild-123-456.scope\",\"suite\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"groups_total\":2,\"groups_ran\":1,\"groups_cached\":0,\"groups_failed\":0,\"failed_groups_truncated\":false,\"failed_groups\":[\"second\"]}\n");
        dfx_run(&c, 48); ASSERT(dfx_ok(&c)); ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        dfx_write(path, "{\"schema\":\"zcl.test_verdict.v1\",\"unit\":\"devbuild-123-456.scope\",\"suite\":\"cccccccccccccccccccccccccccccccc\",\"groups_total\":2,\"groups_ran\":1,\"groups_cached\":0,\"groups_failed\":1,\"failed_groups_truncated\":false,\"failed_groups\":[\"second\"]}\n");
        dfx_run(&c, 48); ASSERT(dfx_ok(&c)); ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        dfx_write(path, "{\"schema\":\"zcl.test_verdict.v1\",\"unit\":\"devbuild-123-456.scope\",\"suite\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"groups_failed\":1,\"failed_groups_truncated\":false,\"failed_groups\":[\"second\"]}\n");
        dfx_run(&c, 48); ASSERT(dfx_ok(&c)); ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        dfx_write(path, "{\"schema\":\"zcl.test_verdict.v1\",\"unit\":\"devbuild-123-456.scope\",\"suite\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"groups_total\":2,\"groups_ran\":-1,\"groups_cached\":0,\"groups_failed\":1,\"failed_groups_truncated\":false,\"failed_groups\":[\"second\"]}\n");
        dfx_run(&c, 48); ASSERT(dfx_ok(&c)); ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        dfx_write(path, "{\"schema\":\"zcl.test_verdict.v1\",\"unit\":\"devbuild-123-456.scope\",\"suite\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"groups_total\":2,\"groups_ran\":0,\"groups_cached\":0,\"groups_failed\":1,\"failed_groups_truncated\":false,\"failed_groups\":[\"second\"]}\n");
        dfx_run(&c, 48); ASSERT(dfx_ok(&c)); ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        dfx_write(path, "{\"schema\":\"zcl.test_verdict.v1\",\"unit\":\"devbuild-123-456.scope\",\"suite\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"groups_total\":2,\"groups_ran\":1,\"groups_cached\":2,\"groups_failed\":1,\"failed_groups_truncated\":false,\"failed_groups\":[\"second\"]}\n");
        dfx_run(&c, 48); ASSERT(dfx_ok(&c)); ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        (void)remove(path);
        /* An identifiable malformed ledger row still makes the unit ambiguous. */
        FILE *append = fopen(jobs_unit, "a"); ASSERT(append != NULL);
        ASSERT(fputs("{\"unit\":\"devbuild-123-456.scope\"}\n", append) >= 0); ASSERT(fclose(append) == 0);
        dfx_run(&c, 48); ASSERT(dfx_ok(&c)); ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        dfx_write(jobs_unit, text);
        /* A repeated scheduler identity is ambiguous, even on an older row. */
        append = fopen(jobs_unit, "a"); ASSERT(append != NULL);
        ASSERT(fputs(text, append) >= 0); ASSERT(fclose(append) == 0);
        dfx_run(&c, 48); ASSERT(dfx_ok(&c)); ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0);
        ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_unnamed"), 2); dfx_end(&c);
        (void)snprintf(text, sizeof(text), "{\"project\":\"z23\",\"cwd\":\"%s\",\"queued\":%ld,\"ended\":%ld,\"rc\":2,\"cmd\":\"make t-fast\",\"unit\":\"devbuild-../invalid.scope\",\"verdict_root\":\"%s\"}\n", wt, now - 10, now, root);
        dfx_write(jobs_unit, text); dfx_run(&c, 48); ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        (void)snprintf(text, sizeof(text), "{\"project\":\"z23\",\"cwd\":\"%s\",\"queued\":%ld,\"ended\":%ld,\"rc\":2,\"cmd\":\"make t-fast\",\"unit\":\"devbuild-987-654.scope\",\"verdict_root\":\"%s\"}\n", wt, now - 10, now, root);
        dfx_write(jobs_unit, text); dfx_run(&c, 48); ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0); dfx_end(&c);
        (void)unsetenv("ZCL_DEV_FACTORY_VERDICTS"); dfx_env(jobs, land, att, proc); PASS();
    }

    failures += dfx_case_failed_group_recency(base, jobs, land, att, proc, now);

    TEST("factory: legacy jobs remain unnamed despite a nearby verdict") {
        char cwd_a[700], cwd_b[700], dir[800], path[900], jobs_c[700], vtext[256];
        (void)snprintf(cwd_a, sizeof(cwd_a), "%s/wt_a", base);
        (void)snprintf(cwd_b, sizeof(cwd_b), "%s/wt_b", base);
        (void)snprintf(jobs_c, sizeof(jobs_c), "%s/jobs_cold.jsonl", base);
        (void)snprintf(dir, sizeof(dir), "%s/build", cwd_a); dfx_mkdirs(dir);
        (void)snprintf(path, sizeof(path), "%s/test-verdict.json", dir);
        (void)snprintf(vtext, sizeof(vtext), "{\"ended_unix\":%ld,\"failed_groups\":[\"nearby\"]}\n", now);
        dfx_write(path, vtext); dfx_cold_fixture(jobs_c, cwd_a, cwd_b, now);
        (void)setenv("ZCL_DEV_FACTORY_JOBS", jobs_c, 1); dfx_run(&c, 48); ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.total"), 4);
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.first.n"), 2);
        ASSERT(dfx_near(&c, "jobs.first_job_per_cwd.first.run_p50_s", 500));
        ASSERT(dfx_near(&c, "jobs.first_job_per_cwd.first.run_p95_s", 900));
        ASSERT(dfx_near(&c, "jobs.first_job_per_cwd.first.run_sum_s", 1400));
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.non_first.n"), 2);
        ASSERT(dfx_near(&c, "jobs.first_job_per_cwd.non_first.run_p50_s", 200));
        ASSERT(dfx_near(&c, "jobs.first_job_per_cwd.non_first.run_p95_s", 300));
        ASSERT(dfx_near(&c, "jobs.first_job_per_cwd.non_first.run_sum_s", 500));
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.tracked_cwds"), 2);
        ASSERT(dfx_bool_is(&c, "jobs.first_job_per_cwd.cwd_cap_hit", false));
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.unknown_jobs"), 0);
        ASSERT(dfx_near(&c, "jobs.cold_build_seconds_estimate", 900));
        ASSERT(dfx_str_is(&c, "jobs.cold_build_basis", "proxy"));
        ASSERT_EQ((int)dfx_num(&c, "jobs.cold_build_unbaselined_first_jobs"), 0);
        ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_named"), 0);
        ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_unnamed"), 2);
        ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_by_class.build.unnamed"), 1);
        ASSERT_EQ((int)dfx_num(&c, "jobs.failed_runs_by_class.t_fast.unnamed"), 1);
        ASSERT(dfx_str_is(&c, "jobs.failed_group_attribution_basis", "observed_unit_bound_verdicts_incomplete"));
        dfx_end(&c); dfx_env(jobs, land, att, proc); PASS();
    }

    TEST("factory: first-seen cwd table caps at 4096 and says so") {
        char capf[700], row[1024];
        FILE *fp;
        (void)snprintf(capf, sizeof(capf), "%s/jobs_cap.jsonl", base);
        fp = fopen(capf, "w");
        ASSERT(fp != NULL);
        for (int i = 0; i < 4097; i++) {
            char cwd[64];
            (void)snprintf(cwd, sizeof(cwd), "/cap/wt%d", i);
            dfx_job_line(row, sizeof(row), "z23", now - 100, now - 90, now - 80,
                         10, 10, 0, 0, "tC", "make", cwd);
            (void)fputs(row, fp);
        }
        (void)fclose(fp);
        (void)setenv("ZCL_DEV_FACTORY_JOBS", capf, 1);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.tracked_cwds"), 4096);
        ASSERT(dfx_bool_is(&c, "jobs.first_job_per_cwd.cwd_cap_hit", true));
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.unknown_jobs"), 1);
        ASSERT(dfx_is_null(&c, "jobs.cold_build_seconds_estimate"));
        dfx_end(&c);
        dfx_env(jobs, land, att, proc);
        PASS();
    }

    TEST("factory: final ledger record need not end in newline") {
        char tailf[700], row[1024];
        (void)snprintf(tailf, sizeof(tailf), "%s/jobs_tail.jsonl", base);
        dfx_job_line(row, sizeof(row), "z23", now - 100, now - 90, now - 80,
                     10, 10, 0, 0, "tC", "make", "/tail/wt");
        row[strcspn(row, "\n")] = '\0';
        dfx_write(tailf, row);
        (void)setenv("ZCL_DEV_FACTORY_JOBS", tailf, 1);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.total"), 1);
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.first.n"), 1);
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.unknown_jobs"), 0);
        dfx_end(&c);
        dfx_env(jobs, land, att, proc);
        PASS();
    }

    TEST("factory: old unrelated cwds do not exhaust the window table") {
        char capf[700], row[1024];
        FILE *fp;
        (void)snprintf(capf, sizeof(capf), "%s/jobs_unknown_cwd.jsonl", base);
        fp = fopen(capf, "w");
        ASSERT(fp != NULL);
        for (int i = 0; i < 4096; i++) {
            char cwd[64];
            (void)snprintf(cwd, sizeof(cwd), "/cap/wt%d", i);
            dfx_job_line(row, sizeof(row), "z23", now - 200000, now - 199990,
                         now - 199980, 10, 10, 0, 0, "tC", "make", cwd);
            (void)fputs(row, fp);
        }
        dfx_job_line(row, sizeof(row), "z23", now - 100, now - 90, now - 80,
                     10, 10, 0, 0, "tC", "make", "/cap/wt0");
        (void)fputs(row, fp);
        dfx_job_line(row, sizeof(row), "z23", now - 100, now - 90, now - 80,
                     10, 900, 0, 0, "tC", "make", "/cap/new");
        (void)fputs(row, fp);
        dfx_job_line(row, sizeof(row), "z23", now - 100, now - 90, now - 80,
                     10, 10, 0, 0, "tC", "make", "/cap/cross");
        (void)fputs(row, fp);
        /* A later ledger row from another project is earlier in time. */
        dfx_job_line(row, sizeof(row), "qedc", now - 300000, now - 299990,
                     now - 299980, 10, 10, 0, 0, "tC", "make", "/cap/cross");
        (void)fputs(row, fp);
        dfx_job_line(row, sizeof(row), "z23", now - 100, now - 90, now - 80,
                     10, 800, 0, 0, "tC", "make", "");
        (void)fputs(row, fp);
        (void)fclose(fp);
        (void)setenv("ZCL_DEV_FACTORY_JOBS", capf, 1);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.total"), 4);
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.tracked_cwds"), 3);
        ASSERT(dfx_bool_is(&c, "jobs.first_job_per_cwd.cwd_cap_hit", false));
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.first.n"), 1);
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.non_first.n"), 2);
        ASSERT(dfx_near(&c, "jobs.first_job_per_cwd.non_first.run_sum_s", 20));
        ASSERT_EQ((int)dfx_num(&c, "jobs.first_job_per_cwd.unknown_jobs"), 1);
        ASSERT(dfx_is_null(&c, "jobs.cold_build_seconds_estimate"));
        ASSERT(dfx_str_is(&c, "jobs.cold_build_basis", "incomplete_untracked_cwds"));
        dfx_end(&c);
        dfx_env(jobs, land, att, proc);
        PASS();
    }

    TEST("factory: cold test verification by cpu threshold, serial counted") {
        char cwd[700], jobs_k[700], all[4096], row[1024];
        size_t n = 0;
        FILE *fp;
        (void)snprintf(cwd, sizeof(cwd), "%s/wt_k", base);
        (void)snprintf(jobs_k, sizeof(jobs_k), "%s/jobs_k.jsonl", base);
        /* cold + -j (800 s), cold + serial (500 s), warm at the threshold
         * (100 s), warm serial (40 s), cold agent-verify (200 s), and two
         * non-test commands containing agent-verify text (ignored). */
#define DFX_K(...)                                                         \
    do {                                                                   \
        dfx_job_line(row, sizeof(row), __VA_ARGS__);                       \
        n += (size_t)snprintf(all + n, sizeof(all) - n, "%s", row);        \
    } while (0)
        DFX_K("z23", now - 900, now - 890, now - 90, 10, 800, 700, 0, "tK1",
              "make -j28 t-fast-exact ONLY=a", cwd);
        DFX_K("z23", now - 800, now - 790, now - 300, 10, 500, 650, 1, "tK2",
              "make t-fast-exact ONLY=b", cwd);
        DFX_K("z23", now - 700, now - 695, now - 595, 5, 100, 600, 0, "tK3",
              "make -j28 t-fast ONLY=c", cwd);
        DFX_K("z23", now - 600, now - 599, now - 559, 1, 40, 30, 0, "tK4",
              "make t-fast-exact ONLY=d", cwd);
        DFX_K("z23", now - 550, now - 540, now - 340, 10, 200, 700, 0, "tK5",
              "make -j28 agent-verify ONLY=e", cwd);
        DFX_K("z23", now - 500, now - 490, now - 10, 10, 900, 900, 0, "tK6",
              "make -j28 agent-verify-evidence LOG=/tmp/v", cwd);
        DFX_K("z23", now - 450, now - 440, now - 10, 10, 900, 900, 0, "tK7",
              "make -j28 z23 LOG=/tmp/agent-verify.log", cwd);
#undef DFX_K
        fp = fopen(jobs_k, "w");
        ASSERT(fp != NULL);
        (void)fputs(all, fp);
        (void)fclose(fp);
        (void)setenv("ZCL_DEV_FACTORY_JOBS", jobs_k, 1);
        dfx_run(&c, 48);
        ASSERT(dfx_ok(&c));
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.build.n"), 2);
        ASSERT_EQ((int)dfx_num(&c, "jobs.classes.t_fast.n"), 5);
        ASSERT_EQ((int)dfx_num(&c, "jobs.cold_t_fast_n"), 3);
        ASSERT(dfx_near(&c, "jobs.cold_t_fast_run_s", 1500));
        ASSERT_EQ((int)dfx_num(&c, "jobs.cold_t_fast_without_j"), 1);
        ASSERT_EQ((int)dfx_num(&c, "jobs.warm_t_fast_n"), 2);
        ASSERT(dfx_near(&c, "jobs.cold_t_fast_cpu_threshold_s", 600));
        dfx_end(&c);
        dfx_env(jobs, land, att, proc);
        PASS();
    }

    failures += dfx_case_malformed_cpu(base, jobs, land, att, proc);
    failures += dfx_case_capability_details(base, jobs, land, att, proc, now);
    failures += dfx_case_dispatch_cpu(base, jobs, land, proc);
    failures += dfx_case_dispatch_sources(base, jobs, land, proc);
    failures += dfx_case_dispatch_latest(base, jobs, land, proc);

_test_next:;
    dfx_unenv();
    if (failures == 0)
        printf("test_dev_factory: all passed\n");
    else
        printf("test_dev_factory: %d FAILED\n", failures);
    return failures;
}
#endif

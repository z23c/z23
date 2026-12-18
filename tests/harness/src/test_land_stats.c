/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Acceptance tests for dev.land.stats (tools/command/native_dev_land_stats.c)
 * against a fixture outcomes ledger with known timestamps across two UTC
 * days. Every expected number below is computed by hand from the rows. */

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "dev/dev_proof.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/directory_compat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <utime.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

#define DLS_PATH "dev.loop.land_stats"
#define DLS_D1 1794614400LL  /* 2026-11-14T00:00:00Z */
#define DLS_D2 1794700800LL  /* 2026-11-15T00:00:00Z */
#define DLS_NOW 1794744000LL /* 2026-11-15T12:00:00Z */

static char dls_attempts[600];
static char dls_r2gate[600]; /* isolated custody for every call; a case repoints it */

struct dls_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void dls_run(struct dls_call *c, const char *ledger, long long hours)
{
    json_init(&c->input);
    json_set_object(&c->input);
    (void)json_push_kv_str(&c->input, "outcomes", ledger);
    (void)json_push_kv_str(&c->input, "attempts", dls_attempts);
    (void)json_push_kv_str(&c->input, "r2gate", dls_r2gate);
    (void)json_push_kv_int(&c->input, "now", DLS_NOW);
    if (hours > 0)
        (void)json_push_kv_int(&c->input, "hours", hours);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    c->request.spec =
        zcl_command_registry_find(zcl_command_catalog(), DLS_PATH, NULL);
    zcl_command_reply_init(&c->reply, "zcl.land_stats.v1");
    zcl_native_handle_dev_land_stats(&c->request, &c->reply);
}

static void dls_end(struct dls_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static int64_t dls_int(const struct json_value *obj, const char *key)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_INT ? json_get_int(v) : -999999;
}

static const struct json_value *dls_sub(const struct dls_call *c, const char *key)
{
    return json_get(&c->reply.data, key);
}

static bool dls_flag(const struct json_value *obj, const char *key)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static void dls_row(FILE *fp, const char *state, const char *phase,
                    const char *dim, long long start, long long end,
                    const char *terminal_key, const char *ts)
{
    (void)fprintf(fp,
                  "{\"seq\":1,\"ts\":\"%s\",\"state\":\"%s\",\"phase\":\"%s\","
                  "\"started\":%lld,\"%s\":%lld,\"dimension\":\"%s\","
                  "\"detail\":\"fixture\"}\n",
                  ts, state, phase, start, terminal_key, end, dim);
}

/* Two days. Day 1: landed 500 s and 800 s, failed prove/lint 600 s, failed
 * prove/test 1200 s, conflict 30 s, cancelled with started 0. Day 2: landed
 * 1000 s, 600 s (landed_at only) and 700 s, failed prove/lint 900 s, failed
 * prebuild 60 s, failed prove/test 120 s with only a ts to date it. One
 * landed row ended before the window and one line is not JSON. */
static void dls_fixture(const char *path)
{
    const char *tr = "terminal_recorded_at";
    FILE *fp = fopen(path, "wb");
    if (!fp)
        abort();
    dls_row(fp, "landed", "", "", DLS_D1 - 64800 - 900, DLS_D1 - 64800, tr,
            "2026-11-13T06:00:00Z");
    (void)fputs("this line is not json\n", fp);
    dls_row(fp, "landed", "", "", DLS_D1 + 3600, DLS_D1 + 4100, tr, "2026-11-14T01:08:20Z");
    dls_row(fp, "landed", "", "", DLS_D1 + 7200, DLS_D1 + 8000, tr, "2026-11-14T02:13:20Z");
    dls_row(fp, "failed", "prove", "lint", DLS_D1 + 10000, DLS_D1 + 10600, tr,
            "2026-11-14T02:56:40Z");
    dls_row(fp, "failed", "prove", "test", DLS_D1 + 12000, DLS_D1 + 13200, tr,
            "2026-11-14T03:40:00Z");
    dls_row(fp, "conflict", "rebase", "", DLS_D1 + 15000, DLS_D1 + 15030, tr,
            "2026-11-14T04:10:30Z");
    dls_row(fp, "cancelled", "", "", 0, DLS_D1 + 20000, tr, "2026-11-14T05:33:20Z");
    dls_row(fp, "landed", "", "", DLS_D2 + 3600, DLS_D2 + 4600, tr, "2026-11-15T01:16:40Z");
    dls_row(fp, "landed", "", "", DLS_D2 + 7200, DLS_D2 + 7800, "landed_at",
            "2026-11-15T02:10:00Z");
    dls_row(fp, "landed", "", "", DLS_D2 + 10000, DLS_D2 + 10700, tr, "2026-11-15T02:58:20Z");
    dls_row(fp, "failed", "prove", "lint", DLS_D2 + 12000, DLS_D2 + 12900, tr,
            "2026-11-15T03:35:00Z");
    dls_row(fp, "failed", "prebuild", "", DLS_D2 + 14000, DLS_D2 + 14060, tr,
            "2026-11-15T03:54:20Z");
    (void)fprintf(fp,
                  "{\"ts\":\"2026-11-15T10:00:00Z\",\"state\":\"failed\","
                  "\"phase\":\"prove\",\"started\":%lld,\"dimension\":\"test\"}\n",
                  DLS_D2 + 36000 - 120);
    (void)fclose(fp);
}

/* A ledger larger than the read cap: filler landed rows of about 1 KiB. */
static void dls_filler(const char *path, const char *ts, bool then_fixture,
                       const char *fixture_path)
{
    char pad[1001];
    FILE *fp = fopen(path, "wb");
    long long end = DLS_D1 - 10 * 86400;
    if (!fp)
        abort();
    memset(pad, 'x', sizeof(pad) - 1);
    pad[sizeof(pad) - 1] = '\0';
    for (int i = 0; i < 34 * 1024; i++)
        (void)fprintf(fp,
                      "{\"ts\":\"%s\",\"state\":\"other\",\"terminal_recorded_at\":%lld,"
                      "\"detail\":\"%s\"}\n",
                      ts, end, pad);
    if (then_fixture) {
        FILE *src = fopen(fixture_path, "rb");
        char buf[4096];
        size_t n;
        if (!src)
            abort();
        while ((n = fread(buf, 1, sizeof(buf), src)) > 0)
            (void)fwrite(buf, 1, n, fp);
        (void)fclose(src);
    }
    (void)fclose(fp);
}

static int dls_totals_case(const char *ledger)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: counts, failure rate, busy time and percentiles are exact") {
        const struct json_value *t, *days, *fb, *ld, *src;
        dls_run(&c, ledger, 48);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        t = dls_sub(&c, "totals");
        ASSERT_EQ(dls_int(t, "landed"), (int64_t)5);
        ASSERT_EQ(dls_int(t, "failed"), (int64_t)5);
        ASSERT_EQ(dls_int(t, "conflict"), (int64_t)1);
        ASSERT_EQ(dls_int(t, "cancelled"), (int64_t)1);
        ASSERT_EQ(dls_int(t, "failure_rate_permille"), (int64_t)500);
        ASSERT_EQ(dls_int(t, "busy_s"), (int64_t)(3130 + 3380));
        ASSERT_EQ(dls_int(t, "days_with_rows"), (int64_t)2);
        ASSERT_EQ(dls_int(t, "busy_permille_mean_of_days"), (int64_t)38);
        days = dls_sub(&c, "days");
        ASSERT_EQ((int)json_size(days), 2);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(days, 0), "day")), "2026-11-14");
        ASSERT_EQ(dls_int(json_at(days, 0), "busy_s"), (int64_t)3130);
        ASSERT_EQ(dls_int(json_at(days, 0), "busy_permille"), (int64_t)36);
        ASSERT_EQ(dls_int(json_at(days, 0), "landed"), (int64_t)2);
        ASSERT_EQ(dls_int(json_at(days, 0), "cancelled"), (int64_t)1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(days, 1), "day")), "2026-11-15");
        ASSERT_EQ(dls_int(json_at(days, 1), "busy_s"), (int64_t)3380);
        ASSERT_EQ(dls_int(json_at(days, 1), "busy_permille"), (int64_t)39);
        ASSERT_EQ(dls_int(json_at(days, 1), "failed"), (int64_t)3);
        fb = dls_sub(&c, "failures_by");
        ASSERT_EQ((int)json_size(fb), 3);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(fb, 0), "dimension")), "lint");
        ASSERT_EQ(dls_int(json_at(fb, 0), "rows"), (int64_t)2);
        ASSERT_EQ(dls_int(json_at(fb, 0), "slot_s"), (int64_t)1500);
        ASSERT_EQ(dls_int(json_at(fb, 0), "slot_min"), (int64_t)25);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(fb, 1), "dimension")), "test");
        ASSERT_EQ(dls_int(json_at(fb, 1), "rows"), (int64_t)2);
        ASSERT_EQ(dls_int(json_at(fb, 1), "slot_s"), (int64_t)1320);
        ASSERT_EQ(dls_int(json_at(fb, 1), "slot_min"), (int64_t)22);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(fb, 2), "phase")), "prebuild");
        ASSERT_EQ(dls_int(json_at(fb, 2), "slot_min"), (int64_t)1);
        ld = dls_sub(&c, "landed_duration");
        ASSERT_EQ(dls_int(ld, "n"), (int64_t)5);
        ASSERT_EQ(dls_int(ld, "median_s"), (int64_t)700);
        ASSERT_EQ(dls_int(ld, "p90_s"), (int64_t)1000);
        src = dls_sub(&c, "source");
        ASSERT_EQ(dls_int(src, "rows_skipped"), (int64_t)1);
        ASSERT(!dls_flag(src, "capped"));
        ASSERT(dls_flag(src, "window_covered"));
        ASSERT(strstr(json_get_str(dls_sub(&c, "screen")), "failure rate: 50.0%") != NULL);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_window_case(const char *ledger)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: a short window keeps only the newer day") {
        dls_run(&c, ledger, 12);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(dls_int(dls_sub(&c, "totals"), "landed"), (int64_t)3);
        ASSERT_EQ(dls_int(dls_sub(&c, "totals"), "failed"), (int64_t)3);
        ASSERT_EQ((int)json_size(dls_sub(&c, "days")), 1);
        dls_end(&c);
        PASS();
    }
    TEST("land.stats: hours out of range and a missing ledger are refused") {
        dls_run(&c, ledger, 721);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_FAILED);
        dls_end(&c);
        dls_run(&c, "test-tmp/land_stats_absent/none.jsonl", 24);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_FAILED);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_read_error_case(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    char empty[600];
    TEST("land.stats: a directory is refused and an empty file is valid") {
        dls_run(&c, dir, 24);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "LEDGER_UNREADABLE");
        dls_end(&c);
        (void)snprintf(empty, sizeof(empty), "%s/empty.jsonl", dir);
        FILE *f = fopen(empty, "wb");
        ASSERT(f != NULL);
        ASSERT(fclose(f) == 0);
        dls_run(&c, empty, 24);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(dls_int(dls_sub(&c, "source"), "bytes_total"), 0);
        ASSERT_EQ(dls_int(dls_sub(&c, "totals"), "landed"), 0);
        dls_end(&c);
        ASSERT(remove(empty) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_boundaries_case(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    char path[600];
    TEST("land.stats: window includes both endpoints and excludes future rows") {
        (void)snprintf(path, sizeof(path), "%s/bounds.jsonl", dir);
        FILE *f = fopen(path, "wb");
        ASSERT(f != NULL);
        const long long times[] = {DLS_NOW - 3601, DLS_NOW - 3600,
                                   DLS_NOW, DLS_NOW + 1};
        for (size_t i = 0; i < sizeof(times) / sizeof(times[0]); i++)
            ASSERT(fprintf(f, "{\"state\":\"landed\",\"terminal_recorded_at\":%lld}\n",
                           times[i]) > 0);
        ASSERT(fclose(f) == 0);
        dls_run(&c, path, 1);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(dls_int(dls_sub(&c, "totals"), "landed"), 2);
        dls_end(&c);
        ASSERT(remove(path) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_rows_cap_case(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    char path[600];
    TEST("land.stats: stopping at the row cap does not claim full coverage") {
        (void)snprintf(path, sizeof(path), "%s/rows-cap.jsonl", dir);
        FILE *f = fopen(path, "wb");
        ASSERT(f != NULL);
        for (unsigned i = 0; i < 200000; i++)
            ASSERT(fputs("{\"state\":\"landed\",\"terminal_recorded_at\":1}\n", f) >= 0);
        ASSERT(fprintf(f, "{\"state\":\"landed\",\"terminal_recorded_at\":%lld}\n",
                       DLS_NOW) > 0);
        ASSERT(fclose(f) == 0);
        dls_run(&c, path, 1);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *src = dls_sub(&c, "source");
        ASSERT(dls_flag(src, "rows_capped"));
        ASSERT(!dls_flag(src, "capped"));
        ASSERT(!dls_flag(src, "window_covered"));
        ASSERT(strstr(json_get_str(dls_sub(&c, "screen")), "only partly covered") != NULL);
        dls_end(&c);
        ASSERT(remove(path) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_cap_case(const char *dir, const char *fixture)
{
    int failures = 0;
    struct dls_call c;
    char big[600];
    TEST("land.stats: a ledger over the read cap is read from its tail and says so") {
        const struct json_value *src;
        (void)snprintf(big, sizeof(big), "%s/big.jsonl", dir);
        dls_filler(big, "2026-11-04T00:00:00Z", true, fixture);
        dls_run(&c, big, 48);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        src = dls_sub(&c, "source");
        ASSERT(dls_flag(src, "capped"));
        ASSERT(dls_int(src, "bytes_read") <= dls_int(src, "bytes_max"));
        ASSERT(dls_int(src, "bytes_total") > dls_int(src, "bytes_max"));
        ASSERT(dls_flag(src, "window_covered"));
        ASSERT_EQ(dls_int(dls_sub(&c, "totals"), "landed"), (int64_t)5);
        ASSERT_EQ(dls_int(dls_sub(&c, "totals"), "failed"), (int64_t)5);
        ASSERT(strstr(json_get_str(dls_sub(&c, "screen")), "capped:") != NULL);
        dls_end(&c);
        (void)remove(big);
        PASS();
    }
    TEST("land.stats: a cap that leaves the window uncovered is reported") {
        const struct json_value *src;
        (void)snprintf(big, sizeof(big), "%s/big.jsonl", dir);
        dls_filler(big, "2026-11-04T00:00:00Z", false, fixture);
        dls_run(&c, big, 24 * 30);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        src = dls_sub(&c, "source");
        ASSERT(dls_flag(src, "capped"));
        ASSERT(!dls_flag(src, "window_covered"));
        ASSERT(strstr(json_get_str(dls_sub(&c, "screen")), "only partly covered") != NULL);
        dls_end(&c);
        (void)remove(big);
        PASS();
    }
_test_next:;
    return failures;
}

static void dls_attempt_fixture(const char *root, const char *name, const char *phases)
{
    char dir[800], path[900];
    (void)snprintf(dir, sizeof(dir), "%s/%s", root, name);
    if (platform_directory_create(dir, 0700) != 0)
        abort();
    (void)snprintf(path, sizeof(path), "%s/phases.txt", dir);
    FILE *f = fopen(path, "wb");
    if (!f || fputs(phases, f) < 0 || fclose(f) != 0)
        abort();
}

static bool dls_cpu_percentiles_null(const struct json_value *v)
{
    const char *keys[] = {"median_cpu_s", "p95_cpu_s", "p99_cpu_s"};
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) {
        const struct json_value *value = json_get(v, keys[i]);
        if (!value || value->type != JSON_NULL) return false;
    }
    return true;
}

static void dls_wall_fixture(const char *root, const char *leaf, int i)
{
    if (i > 6 && i < 100) return;
    char dir[850], path[900];
    (void)snprintf(dir, sizeof dir, "%s/%s/logs", root, leaf);
    if (platform_directory_create(dir, 0700) != 0) abort();
    (void)snprintf(path, sizeof path, "%s/phases.txt", dir);
    FILE *f = fopen(path, "wb");
    if (!f) abort();
    const char *end = "dimension_lint_and_test";
    const char *fmt = "zcl.dev_proof_phase.v1 %-28s %8d ms  (cumulative %8d ms)\n";
    if (fprintf(f, fmt, "dimension_compile", 10, 10) < 0) abort();
    if (i == 3 && fprintf(f, fmt, end, 10, 20) < 0) abort();
    if (fprintf(f, fmt, end, 50, i == 4 ? 1 : (i + 1) * 1250) < 0) abort();
    if (i == 5 && fputs("partial", f) < 0) abort();
    if (i == 6 && fputc(0, f) == EOF) abort();
    if (fclose(f)) abort();
}

static bool dls_wall_observed(const struct dls_call *c)
{
    const struct json_value *v = dls_sub(c, "physical_proof_wall");
    return v && dls_int(v, "sampled_attempts") == 3 &&
           dls_int(v, "unknown_attempts") == 100 &&
           json_get_real(json_get(v, "median_s")) == 2.5 &&
           json_get_real(json_get(v, "p95_s")) == 3.75 &&
           json_get_real(json_get(v, "p99_s")) == 3.75;
}

static int dls_physical_cpu_case(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    char ledger[700], leaf[128], phase[512];
    const char *local = "a1c17489f45bcfa3919ae6f7f5408b8e8e896ba5";
    const char *base = "70355c604273d3f5997ae9fcfb8a480e738c622a";
    TEST("land.stats: physical retry cost keeps a shared train ambiguous") {
        (void)snprintf(ledger, sizeof ledger, "%s/physical.jsonl", dir);
        FILE *f = fopen(ledger, "wb");
        ASSERT(f != NULL);
        for (int i = 1; i <= 100; i++)
            ASSERT(fprintf(f, "{\"seq\":%d,\"state\":\"landed\",\"terminal_recorded_at\":%lld,"
                           "\"ts\":\"2026-11-15T01:00:00Z\",\"started\":%lld,"
                           "\"local\":\"%s\",\"base\":\"%s\"}\n",
                           i, DLS_NOW, DLS_D2 + 3600 + i, local, base) > 0);
        ASSERT_EQ(fclose(f), 0);
        (void)snprintf(dls_attempts, sizeof dls_attempts, "%s/physical", dir);
        ASSERT_EQ(platform_directory_create(dls_attempts, 0700), 0);
        /* Reverse ID order against CPU time. The collision precedes every
         * valid sample in ID order and the incomplete attempt has no rank. */
        for (int i = 0; i < 103; i++) {
            (void)snprintf(leaf, sizeof leaf, "%s-%s.%06d", local, base, i);
            (void)snprintf(phase, sizeof phase,
                "step=attempt proof_attempt_id=%064d attempt=%s local=%s base=%s\n"
                "proof_cpu_self_ms=%d\n%s", i == 101 ? 2 : 102 - i, leaf, local, base,
                i * 1000, i == 102 ? "" : "proof_cpu_children_ms=0\n");
            dls_attempt_fixture(dls_attempts, leaf, phase);
            dls_wall_fixture(dls_attempts, leaf, i);
        }
        dls_run(&c, ledger, 24);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *v = dls_sub(&c, "physical_proof_cpu");
        ASSERT(v && v->type == JSON_OBJ);
        ASSERT_EQ(dls_int(v, "sampled_attempts"), 100);
        ASSERT_EQ(dls_int(v, "unknown_attempts"), 3);
        ASSERT(json_get_real(json_get(v, "observed_cpu_s")) == 4950.0);
        ASSERT(json_get_real(json_get(v, "median_cpu_s")) == 49.0);
        ASSERT(json_get_real(json_get(v, "p95_cpu_s")) == 94.0);
        ASSERT(json_get_real(json_get(v, "p99_cpu_s")) == 98.0);
        ASSERT(dls_wall_observed(&c));
        ASSERT_EQ(dls_int(dls_sub(&c, "landed_proof_cpu"), "sampled_attempts"), 0);
        ASSERT_EQ(dls_int(dls_sub(&c, "queue_wait"), "p95_s"), 95);
        ASSERT_EQ(dls_int(dls_sub(&c, "queue_wait"), "p99_s"), 99);
        dls_end(&c);
        for (int i = 103; i < 129; i++) {
            (void)snprintf(leaf, sizeof leaf, "%s-%s.%06d", local, base, i);
            dls_attempt_fixture(dls_attempts, leaf, "");
        }
        dls_run(&c, ledger, 24);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        v = dls_sub(&c, "physical_proof_cpu");
        ASSERT(json_get_bool(json_get(v, "capped")));
        ASSERT_EQ(dls_int(v, "unknown_attempts"), 129);
        ASSERT(dls_cpu_percentiles_null(v));
        const struct json_value *wall = dls_sub(&c, "physical_proof_wall");
        ASSERT(wall && dls_flag(wall, "capped"));
        ASSERT(json_get(wall, "median_s") && json_get(wall, "median_s")->type == JSON_NULL);
        ASSERT(json_get(v, "observed_cpu_s") && json_get(v, "observed_cpu_s")->type == JSON_NULL);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_landed_cpu_case(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    char ledger[700], path[900], header[512];
    static const char local[] = "a1c17489f45bcfa3919ae6f7f5408b8e8e896ba5";
    static const char base[] = "70355c604273d3f5997ae9fcfb8a480e738c622a";
    static const char *const tails[] = {
        "proof_cpu_self_ms=1200\nproof_cpu_children_ms=300\n",
        "", "proof_cpu_self_ms=1200\n",
        "proof_cpu_self_ms=-1\nproof_cpu_children_ms=300\n",
        "proof_cpu_self_ms=1\nproof_cpu_self_ms=2\nproof_cpu_children_ms=3\n",
        "proof_cpu_self_ms=1\nproof_cpu_children_ms=3",
        "proof_cpu_self_ms=1\nproof_cpu_children_ms=3\nlate_note=1\n",
        "proof_cpu_self_ms=1200\nproof_cpu_children_ms=300\n" /* absent header */
    };
    TEST("land.stats: one terminal CPU sample per shared proof, unavailable is unknown") {
        (void)snprintf(ledger, sizeof ledger, "%s/cpu.jsonl", dir);
        FILE *f = fopen(ledger, "wb");
        ASSERT(f != NULL);
        for (int seq = 1; seq <= 2; seq++)
            ASSERT(fprintf(f, "{\"seq\":%d,\"state\":\"landed\",\"terminal_recorded_at\":%lld,"
                           "\"local\":\"%s\",\"base\":\"%s\"}\n", seq, DLS_NOW, local, base) > 0);
        ASSERT_EQ(fclose(f), 0);
        (void)snprintf(dls_attempts, sizeof dls_attempts, "%s/cpu", dir);
        ASSERT_EQ(platform_directory_create(dls_attempts, 0700), 0);
        char leaf[128];
        (void)snprintf(leaf, sizeof leaf, "%s-%s.abcdef", local, base);
        dls_attempt_fixture(dls_attempts, leaf, "");
        (void)snprintf(path, sizeof path, "%s/%s/phases.txt", dls_attempts, leaf);
        (void)snprintf(header, sizeof header,
            "step=attempt proof_attempt_id=%064d attempt=%s local=%s base=%s\n", 1, leaf, local, base);
        for (size_t i = 0; i < sizeof tails / sizeof tails[0]; i++) {
            f = fopen(path, "wb");
            ASSERT(f != NULL);
            ASSERT(fprintf(f, "%sstep=compile elapsed_ms=100\n%s",
                           i == 7 ? "" : header, tails[i]) > 0);
            ASSERT_EQ(fclose(f), 0);
            dls_run(&c, ledger, 24);
            ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
            const struct json_value *v = dls_sub(&c, "landed_proof_cpu");
            ASSERT_EQ(dls_int(v, "sampled_attempts"), i ? 0 : 1);
            ASSERT_EQ(dls_int(v, "sampled_rows"), i ? 0 : 2);
            ASSERT_EQ(dls_int(v, "unknown_rows"), i ? 2 : 0);
            ASSERT_EQ(dls_int(json_at(dls_sub(&c, "proof_steps"), 0), "rows"), 1);
            const struct json_value *cpu = json_get(v, "observed_cpu_s");
            ASSERT(cpu && (i ? cpu->type == JSON_NULL : json_get_real(cpu) == 1.5));
            ASSERT(strstr(json_get_str(dls_sub(&c, "screen")),
                          i ? "landed proof CPU: unknown" : "landed proof CPU: 1.500 s"));
            dls_end(&c);
        }
        f = fopen(path, "wb");
        ASSERT(f != NULL);
        ASSERT_EQ(fclose(f), 0);
        dls_run(&c, ledger, 24);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(dls_int(dls_sub(&c, "landed_proof_cpu"), "unknown_rows"), 2);
        ASSERT(json_get(dls_sub(&c, "landed_proof_cpu"), "observed_cpu_s")->type == JSON_NULL);
        const struct json_value *steps = dls_sub(&c, "proof_steps");
        ASSERT(steps && steps->type == JSON_ARR && json_size(steps) == 0);
        dls_end(&c);
        ASSERT_EQ(remove(path), 0);
        dls_run(&c, ledger, 24);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "ATTEMPT_UNREADABLE");
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_attempt_identity_case(const char *dir, unsigned mode)
{
    int failures = 0;
    struct dls_call c;
    char root[600], ledger[700], leaf[192], header[1024], phase[1300];
    const char *local = mode == 6
        ? "a1c17489f45bcfa3919ae6f7f5408b8e8e896ba5a1c17489f45bcfa3919ae6f7"
        : "a1c17489f45bcfa3919ae6f7f5408b8e8e896ba5";
    const char *base = mode == 6
        ? "70355c604273d3f5997ae9fcfb8a480e738c622a70355c604273d3f5997ae9fc"
        : "70355c604273d3f5997ae9fcfb8a480e738c622a";
    static const char id[] = "27aa8a3a3c81545e05dcbfdcc71180e15c7fed84c9224d52df4aa14478e06571";
    TEST("land.stats: identity header is bound and timed steps remain validated") {
        (void)snprintf(root, sizeof(root), "%s/identity%u", dir, mode);
        ASSERT(platform_directory_create(root, 0700) == 0);
        (void)snprintf(dls_attempts, sizeof(dls_attempts), "%s/identity%u/attempts", dir, mode);
        ASSERT(platform_directory_create(dls_attempts, 0700) == 0);
        (void)snprintf(ledger, sizeof(ledger), "%s/outcomes.jsonl", root);
        FILE *f = fopen(ledger, "wb");
        ASSERT(f != NULL);
        ASSERT(fprintf(f, "{\"seq\":4757,\"state\":\"landed\",\"terminal_recorded_at\":%lld,"
                       "\"local\":\"%s\",\"base\":\"%s\"}\n", DLS_NOW, local, base) > 0);
        ASSERT(fclose(f) == 0);
        (void)snprintf(leaf, sizeof(leaf), "%s-%s.bRw65p", local, base);
        (void)snprintf(header, sizeof(header),
            "step=attempt proof_attempt_id=%s attempt=%s local=%s base=%s%s\n",
            mode == 1 ? "invalid" : id, mode == 2 ? "wrong" : leaf,
            mode == 7 ? "A1c17489f45bcfa3919ae6f7f5408b8e8e896ba5" :
            mode == 8 ? "a1c17489f45bcfa3919ae6f7f5408b8e8e896ba" : local,
            base, mode == 3 ? " elapsed_ms=0" : "");
        (void)snprintf(phase, sizeof(phase), "%s%sproof_cpu_self_ms=1\nproof_cpu_children_ms=2\n", header,
            mode == 4 ? "step=compile elapsed_ms=bad\n" :
            mode == 5 ? header : "step=compile elapsed_ms=100\n");
        dls_attempt_fixture(dls_attempts, leaf, phase);
        dls_run(&c, ledger, 24);
        if (mode == 0 || mode == 6) {
            ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
            const struct json_value *p = dls_sub(&c, "proof_steps");
            ASSERT(p && p->type == JSON_ARR && json_size(p) == 1);
            ASSERT_STR_EQ(json_get_str(json_get(json_at(p, 0), "step")), "compile");
            ASSERT(json_get(json_at(p, 0), "cpu_s")->type == JSON_NULL);
        } else {
            ASSERT(c.reply.status == ZCL_COMMAND_STATUS_FAILED);
            ASSERT_STR_EQ(c.reply.error.code, "ATTEMPT_UNREADABLE");
        }
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}


#if !defined(_WIN32)
static int dls_physical_omitted_case(const char *ledger)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: omitted failures suppress CPU ranks while keeping the measured total") {
        FILE *f = fopen(ledger, "ab");
        ASSERT(f != NULL);
        for (int i = 0; i < 4097; i++)
            ASSERT(fprintf(f, "{\"state\":\"failed\",\"terminal_recorded_at\":%lld}\n", DLS_NOW) > 0);
        ASSERT_EQ(fclose(f), 0);
        dls_run(&c, ledger, 24);
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *v = dls_sub(&c, "physical_proof_cpu");
        ASSERT(dls_flag(v, "capped"));
        ASSERT_EQ(dls_int(v, "sampled_attempts"), 1);
        ASSERT(json_get_real(json_get(v, "observed_cpu_s")) == 1.5);
        ASSERT(dls_cpu_percentiles_null(v));
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static bool dls_failed_row(FILE *f, const char *root,
                           const struct zcl_dev_proof_history_failure *failure,
                           bool bad_digest, bool duplicate_key)
{
    return fprintf(f, "{\"seq\":8,\"state\":\"failed\",\"terminal_recorded_at\":%lld,"
        "\"local\":\"%s\",\"base\":\"%s\",\"failed_proof_root\":\"%s\","
        "\"failed_proof_attempt\":\"%s\",\"failed_proof_request_sha3\":\"%s\","
        "\"failed_proof_archive_sha3\":\"%s\"%s}\n",
        DLS_NOW, failure->local, failure->base, root, failure->attempt,
        failure->request_sha3, bad_digest ? "invalid" : failure->archive_sha3,
        duplicate_key ? ",\"failed_proof_attempt\":\"invalid\"" : "") > 0;
}

static bool dls_failed_append_phase(const char *phase, unsigned mode)
{
    FILE *f = fopen(phase, "a");
    if (!f) return false;
    bool ok = fputs("step=compile elapsed_ms=200 cpu_user_us=1200000 cpu_system_us=300000\n", f) >= 0;
    if (mode == 6 && fputs("step=lint elapsed_ms=bad\n", f) < 0) ok = false;
    const char *self = mode == 10 ? "proof_cpu_self_ms=-1\n" :
        mode == 11 ? "proof_cpu_self_ms=18446744073709551615\n" : "proof_cpu_self_ms=1200\n";
    if (fputs(self, f) < 0) ok = false;
    if (mode == 9 && fputs(self, f) < 0) ok = false;
    if (mode != 3 && fputs("proof_cpu_children_ms=300\n", f) < 0) ok = false;
    if (mode == 12 && fputs("late_note=1\n", f) < 0) ok = false;
    return fclose(f) == 0 && ok;
}

static bool dls_failed_legacy_phase(const char *phase)
{
    FILE *f = fopen(phase, "w");
    if (!f) return false;
    bool ok = fputs("step=compile elapsed_ms=200\nproof_cpu_self_ms=1200\nproof_cpu_children_ms=300\n", f) >= 0;
    return fclose(f) == 0 && ok;
}

static bool dls_failed_containment(const char *root, const char *attempt,
                                   const char *phase, unsigned mode)
{
#if defined(_WIN32)
    (void)root; (void)attempt; (void)phase;
    return mode < 14;
#else
    if (mode == 14) return chmod(phase, 0664) == 0;
    if (mode == 15) {
        char link_path[800];
        int n = snprintf(link_path, sizeof(link_path), "%s/linked-phase", root);
        return n > 0 && (size_t)n < sizeof(link_path) && link(phase, link_path) == 0;
    }
    if (mode == 16) return chmod(attempt, 0755) == 0;
    return true;
#endif
}


static bool dls_failed_make_attempt(const char *root, unsigned mode, char *attempt,
                                    size_t cap, struct zcl_dev_proof_history_failure *out)
{
    static const char local[] = "a1c17489f45bcfa3919ae6f7f5408b8e8e896ba5";
    static const char base[] = "70355c604273d3f5997ae9fcfb8a480e738c622a";
    char phase[1300];
    if (!zcl_dev_proof_test_failure_attempt_prepare(root, local, base, attempt, cap) ||
        snprintf(phase, sizeof(phase), "%s/phases.txt", attempt) >= (int)sizeof(phase) ||
        !dls_failed_append_phase(phase, mode) ||
        !zcl_dev_proof_test_failure_attempt_settle(root, local, base, attempt,
            mode == 5 || mode == 0 ? "child_proof_test_failed\ntest test_verifier_images: fixture" :
            "child_proof_test_failed"))
        return false;
    const char *leaf = strrchr(attempt, '/');
    if (!leaf || !zcl_dev_proof_history_failure_read(root, leaf + 1, out)) return false;
    if (mode == 7) return remove(phase) == 0;
    if (!dls_failed_containment(root, attempt, phase, mode)) return false;
    return mode != 13 || dls_failed_legacy_phase(phase);
}

static bool dls_failed_ledger(const char *ledger, const char *root, unsigned mode,
    const struct zcl_dev_proof_history_failure *one, const struct zcl_dev_proof_history_failure *two)
{
    FILE *f = fopen(ledger, "wb");
    if (!f) return false;
    bool ok = dls_failed_row(f, root, one, mode == 2, mode == 8);
    if (mode == 0 && !dls_failed_row(f, root, one, false, false)) ok = false;
    if (mode == 1 && fprintf(f, "{\"state\":\"failed\",\"terminal_recorded_at\":%lld}\n", DLS_NOW) <= 0) ok = false;
    if (mode == 4 && fprintf(f, "{\"state\":\"landed\",\"terminal_recorded_at\":%lld,"
        "\"local\":\"%s\",\"base\":\"%s\"}\n", DLS_NOW, one->local, one->base) <= 0) ok = false;
    if (mode == 5 && !dls_failed_row(f, root, two, false, false)) ok = false;
    return fclose(f) == 0 && ok;
}

static bool dls_failed_fixture(const char *dir, unsigned mode, char *ledger, size_t cap)
{
    char root[600], attempt[1200], attempt2[1200];
    struct zcl_dev_proof_history_failure one, two;
    (void)snprintf(root, sizeof(root), "%s/failed%u", dir, mode);
    if (platform_directory_create(root, 0700) != 0 ||
        !dls_failed_make_attempt(root, mode, attempt, sizeof(attempt), &one)) return false;
    if (mode == 5 && !dls_failed_make_attempt(root, 0, attempt2, sizeof(attempt2), &two)) return false;
    (void)snprintf(dls_attempts, sizeof(dls_attempts), "%s/.cache/zcl-dev-proof/attempts", root);
    if (snprintf(ledger, cap, "%s/outcomes.jsonl", root) >= (int)cap) return false;
    return dls_failed_ledger(ledger, root, mode, &one, &two);
}

static bool dls_failed_duplicate_values(const struct json_value *v, const struct json_value *cpu)
{
    return dls_int(v, "sampled_rows") == 2 && dls_int(v, "sampled_attempts") == 1 &&
        dls_int(v, "unknown_rows") == 0 && json_get_real(cpu) == 1.5;
}

static bool dls_failed_cpu_values(const struct json_value *v, unsigned mode)
{
    const struct json_value *cpu = json_get(v, "observed_cpu_s");
    if (!cpu) return false;
    switch (mode) {
    case 0: return dls_failed_duplicate_values(v, cpu);
    case 5: return dls_int(v, "sampled_attempts") == 2 && json_get_real(cpu) == 3.0;
    case 1: return dls_int(v, "unknown_rows") == 1 && json_get_real(cpu) == 1.5;
    case 6:
    case 13:
    case 14: return dls_int(v, "unknown_rows") == 0 && json_get_real(cpu) == 1.5;
    default:
        return dls_int(v, "unknown_rows") == 1 && cpu->type == JSON_NULL &&
            (mode != 4 || dls_int(v, "overlap_with_landed_rows") == 1);
    }
}

static bool dls_repeat_question(const struct json_value *v, unsigned mode)
{
    const struct json_value *q = json_get(v, "repeat_question");
    if (mode != 5) return q && q->type == JSON_NULL;
    if (!q || q->type != JSON_OBJ || !dls_flag(q, "advisory_only")) return false;
    const char *first = json_get_str(json_get(q, "first_attempt"));
    const char *last = json_get_str(json_get(q, "last_attempt"));
    return first && last && strcmp(first, last) &&
        !strcmp(json_get_str(json_get(q, "group")), "test_verifier_images") &&
        dls_int(q, "attempts") == 2 && json_get_real(json_get(q, "observed_cpu_s")) == 3.0;
}

static int dls_failed_cpu_case(const char *dir, unsigned mode)
{
    int failures = 0;
    struct dls_call c;
    char ledger[700];
    TEST("land.stats: failed CPU is bounded, deduplicated and explicitly observational") {
        ASSERT(dls_failed_fixture(dir, mode, ledger, sizeof(ledger)));
        dls_run(&c, ledger, 24);
        if (mode == 9 || mode == 10 || mode == 11) {
            ASSERT(c.reply.status == ZCL_COMMAND_STATUS_FAILED);
            ASSERT_STR_EQ(c.reply.error.code, "ATTEMPT_UNREADABLE");
        } else {
            ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
            const struct json_value *v = dls_sub(&c, "failed_proof_cpu");
            ASSERT(v && v->type == JSON_OBJ);
            ASSERT_STR_EQ(json_get_str(json_get(v, "source")), "retained_mutable_phases_not_receipt_bound");
            ASSERT(dls_failed_cpu_values(v, mode));
            ASSERT(dls_repeat_question(v, mode));
            if (mode == 0 || mode == 4 || mode == 5) {
                const struct json_value *physical = dls_sub(&c, "physical_proof_cpu");
                ASSERT_EQ(dls_int(physical, "sampled_attempts"), mode == 5 ? 2 : 1);
                ASSERT(json_get_real(json_get(physical, "median_cpu_s")) == 1.5);
                ASSERT(json_get_real(json_get(physical, "p95_cpu_s")) == 1.5);
                ASSERT(json_get_real(json_get(physical, "p99_cpu_s")) == 1.5);
            }
        }
        dls_end(&c);
        if (mode == 0) failures += dls_physical_omitted_case(ledger);
        PASS();
    }
_test_next:;
    return failures;
}

#endif

static int dls_shared_wait(const char *path)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: only a shared publication with one proof owner adjusts wait") {
        for (int mode = 0; mode < 5; mode++) {
            FILE *f = fopen(path, "wb");
            ASSERT(f != NULL);
            /* Follower first in the ledger and in member sort order. */
            for (int i = 0; i < 2; i++) {
                bool owner = mode == 2 || (i && mode != 3);
                (void)fprintf(f, "{\"state\":\"landed\",\"ts\":\"2026-11-15T01:00:0%dZ\","
                    "\"started\":%lld,\"terminal_recorded_at\":%lld,"
                    "\"local\":\"a\",\"base\":\"base\",\"proof_intent\":\"a@base\","
                    "\"train_commit\":\"member%d\",\"publication_proof\":\"%064d\","
                    "\"lifecycle\":{%s}}\n", i ? 0 : 3,
                    DLS_D2 + (i ? (mode == 4 ? 3601 : 3610) : 4010), DLS_NOW,
                    i, mode == 1 ? i + 1 : 1, owner ?
                    "\"proof_attempt_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"" : "");
            }
            ASSERT_EQ(fclose(f), 0);
            dls_run(&c, path, 24);
            const struct json_value *q = dls_sub(&c, "queue_wait");
            ASSERT_EQ(dls_int(q, "rows"), 2);
            ASSERT_EQ(dls_int(q, "p90_s"), mode ? 407 : 10);
            ASSERT_EQ(dls_int(q, "median_s"), mode == 4 ? 1 : mode ? 10 : 7);
            ASSERT_EQ(dls_int(q, "shared_start_rows"), mode ? 0 : 1);
            dls_end(&c);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static void dls_v2_fixture(const char *path, bool missing)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        abort();
    for (int i = 0; i < 5; i++) {
        const char *notes[] = {"retry", "solo1", "solo2", "solo3", "solo4"};
        const char *ts = i == 3 ? "2026-11-15T02:00:00Z" : "2026-11-15T01:00:00Z";
        const char *local = i < 3 ? "a" : i == 3 ? "b" : "c";
        (void)fputs("{\"state\":\"landed\",", f);
        if (i != 4)
            (void)fprintf(f, "\"ts\":\"%s\",", ts);
        (void)fprintf(f, "\"started\":%lld,"
                      "\"terminal_recorded_at\":%lld,\"local\":\"%s\",\"base\":\"base\","
                      "\"train_group\":\"%s\",\"train_commit\":\"member%d\",\"note\":\"%s\"}\n",
                      DLS_D2 + 3610 + 10 * i, DLS_NOW, local,
                      i < 3 ? "train" : "", i, notes[i]);
    }
    (void)fprintf(f, "{\"state\":\"failed\",\"terminal_recorded_at\":%lld,"
                  "\"note\":\"retry\"}\n", DLS_NOW);
    if (missing)
        (void)fprintf(f, "{\"state\":\"landed\",\"terminal_recorded_at\":%lld,"
                      "\"local\":\"absent\",\"base\":\"base\"}\n", DLS_NOW);
    if (fclose(f) != 0)
        abort();
}

static int dls_v2_happy(const char *ledger)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: queue wait, proof cost, trains and retry notes") {
        dls_run(&c, ledger, 24);
        const struct json_value *q = dls_sub(&c, "queue_wait");
        const struct json_value *a = dls_sub(&c, "attempts");
        const struct json_value *p = dls_sub(&c, "proof_steps");
        const struct json_value *t = dls_sub(&c, "trains");
        const struct json_value *n = dls_sub(&c, "notes");
        const struct json_value *fp;
        ASSERT_EQ(dls_int(q, "rows"), 3);
        ASSERT_EQ(dls_int(q, "median_s"), 20);
        ASSERT_EQ(dls_int(q, "p90_s"), 30);
        ASSERT(dls_flag(a, "readable"));
        ASSERT_EQ(dls_int(a, "found"), 3);
        ASSERT_EQ(dls_int(a, "missing"), 0);
        ASSERT_EQ((int)json_size(p), 5);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(p, 0), "step")), "alpha");
        /* Review finding 1: a shared attempt is physical work once, not once per member. */
        ASSERT_EQ(dls_int(json_at(p, 0), "rows"), 2);
        ASSERT(json_get_real(json_get(json_at(p, 0), "elapsed_s")) == 3.5);
        ASSERT(json_get_real(json_get(json_at(p, 0), "cpu_s")) == 1.5);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(p, 1), "step")), "gamma");
        ASSERT_EQ(dls_int(json_at(p, 1), "rows"), 1);
        ASSERT(json_get_real(json_get(json_at(p, 1), "elapsed_s")) == 3.0);
        ASSERT(json_get_real(json_get(json_at(p, 1), "cpu_s")) == 2.0);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(p, 2), "step")), "beta");
        ASSERT_EQ(dls_int(json_at(p, 2), "rows"), 3);
        ASSERT(json_get_real(json_get(json_at(p, 2), "elapsed_s")) == 2.0);
        ASSERT(json_get_real(json_get(json_at(p, 2), "cpu_s")) == 1.0);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(p, 3), "step")), "epsilon");
        ASSERT_EQ(dls_int(json_at(p, 3), "rows"), 2);
        ASSERT(json_get_real(json_get(json_at(p, 3), "elapsed_s")) == 0.3);
        ASSERT(json_get_real(json_get(json_at(p, 3), "cpu_s")) == 0.3);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(p, 4), "step")), "delta");
        ASSERT_EQ(dls_int(json_at(p, 4), "rows"), 1);
        ASSERT(json_get_real(json_get(json_at(p, 4), "elapsed_s")) == 0.1);
        ASSERT(json_get_real(json_get(json_at(p, 4), "cpu_s")) == 0.1);
        ASSERT_EQ(dls_int(t, "proofs"), 3);
        ASSERT_EQ(dls_int(t, "rows"), 5);
        ASSERT_EQ(dls_int(t, "median_rows_per_proof"), 1);
        ASSERT_EQ(dls_int(t, "max_rows_per_proof"), 3);
        ASSERT_EQ(dls_int(n, "distinct"), 5);
        ASSERT_EQ(dls_int(n, "repeated"), 1);
        ASSERT_EQ(dls_int(n, "rows_in_repeated"), 2);
        /* Every note here landed on its first row; solo4 carries no ts, so it
         * has a yield and no lead. */
        fp = dls_sub(&c, "first_pass");
        ASSERT_EQ(dls_int(fp, "notes"), 5);
        ASSERT_EQ(dls_int(fp, "landed_first"), 5);
        ASSERT_EQ(dls_int(fp, "permille"), 1000);
        ASSERT_EQ(dls_int(fp, "unlanded"), 0);
        ASSERT_EQ(dls_int(fp, "lead_rows"), 4);
        ASSERT_EQ(dls_int(fp, "lead_median_s"), 39600);
        ASSERT_EQ(dls_int(fp, "lead_p95_s"), 39600);
        ASSERT_EQ(dls_int(fp, "lead_p99_s"), 39600);
        const char *screen = json_get_str(dls_sub(&c, "screen"));
        ASSERT(strstr(screen, "queue wait: median 20 s, p90 30 s, 3 row(s)\n") != NULL);
        ASSERT(strstr(screen, "proof steps: alpha 1.167 s/attempt gamma 1.000 s/attempt "
                      "beta 0.667 s/attempt; attempts missing: 0\n") != NULL);
        ASSERT(strstr(screen, "trains: 3 proofs, 5 rows, max 3 per proof\n") != NULL);
        ASSERT(strstr(screen, "resubmits: 1 repeated notes, 2 rows\n") != NULL);
        ASSERT(strstr(screen, "first pass: 5 of 5 notes (1000 permille), unlanded 0; "
                      "lead to main median 39600 s over 4 notes\n") != NULL);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_v2_registry(const char *ledger)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: fixture attempts override is accepted by the registry") {
        char why[256];
        dls_run(&c, ledger, 24);
        ASSERT(zcl_command_registry_input_validate(c.request.spec, &c.input, why, sizeof(why)));
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_v2_missing(const char *ledger)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: missing attempt excluded from proof costs") {
        dls_run(&c, ledger, 24);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "found"), 3);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "missing"), 1);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "rows_attributed"), 5);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "rows_unattributed"), 1);
        ASSERT_EQ(dls_int(json_at(dls_sub(&c, "proof_steps"), 0), "rows"), 2);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_v2_unreadable(const char *ledger, const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: unreadable attempts are unknown, not zero cost") {
        (void)snprintf(dls_attempts, sizeof(dls_attempts), "%s/absent", dir);
        dls_run(&c, ledger, 24);
        ASSERT(!dls_flag(dls_sub(&c, "attempts"), "readable"));
        ASSERT(dls_cpu_percentiles_null(dls_sub(&c, "physical_proof_cpu")));
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "landed_rows"), 6);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "rows_attributed"), 0);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "rows_unattributed"), 6);
        const struct json_value *retried = json_get(dls_sub(&c, "attempts"), "proof_pairs_retried");
        ASSERT(retried && retried->type == JSON_NULL);
        const struct json_value *bindings = json_get(dls_sub(&c, "attempts"), "bindings");
        ASSERT(bindings && bindings->type == JSON_NULL);
        ASSERT(dls_sub(&c, "proof_steps") != NULL);
        ASSERT_EQ((int)dls_sub(&c, "proof_steps")->type, (int)JSON_NULL);
        ASSERT(strstr(json_get_str(dls_sub(&c, "screen")),
                      "proof steps: attempts directory unreadable") != NULL);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static void dls_repair_seed_shared(FILE *f, const char *kind)
{
    (void)fputs("{\"state\":\"landed\",\"terminal_recorded_at\":1794744000,"
                "\"started\":1794704410,\"ts\":\"2026-11-15T01:00:00Z\","
                "\"local\":\"a\",\"base\":\"base\",\"train_group\":\"\","
                "\"train_commit\":\"a1\",\"note\":\"n1\"}\n"
                "{\"state\":\"landed\",\"terminal_recorded_at\":1794744000,"
                "\"local\":\"a\",\"base\":\"base\",\"train_group\":\"\","
                "\"train_commit\":\"a2\",\"note\":\"n2\"}\n"
                "{\"state\":\"failed\",\"terminal_recorded_at\":1794744000,"
                "\"local\":\"a\",\"base\":\"base\",\"note\":\"n3\"}\n"
                "{\"seq\":4,\"state\":\"landed\",\"terminal_recorded_at\":1794744000,"
                "\"note\":\"n4\"}\n", f);
    if (strcmp(kind, "repeat") == 0)
        (void)fputs("{\"seq\":8,\"state\":\"landed\",\"terminal_recorded_at\":1794744000,"
                    "\"local\":\"a\",\"base\":\"base\",\"train_commit\":\"a2\"}\n", f);
    dls_attempt_fixture(dls_attempts, "a-base.AAAAAA",
                        "step=alpha elapsed_ms=1500 cpu_user_us=300000 cpu_system_us=200000\n");
    if (strcmp(kind, "train_retry") == 0)
        dls_attempt_fixture(dls_attempts, "a-base.BBBBBB",
                            "step=alpha elapsed_ms=9000 cpu_user_us=0 cpu_system_us=0\n");
}

static void dls_repair_seed_retry(FILE *f, const char *kind)
{
    char phase[900];
    struct utimbuf stamp = {1794743999, 1794743999};
    dls_attempt_fixture(dls_attempts, "a-base.AAAAAA",
                        "step=alpha elapsed_ms=1000 cpu_user_us=0 cpu_system_us=0\n");
    dls_attempt_fixture(dls_attempts, "a-base.BBBBBB",
                        "step=alpha elapsed_ms=9000 cpu_user_us=0 cpu_system_us=0\n");
    (void)snprintf(phase, sizeof(phase), "%s/a-base.AAAAAA/phases.txt", dls_attempts);
    if (utime(phase, &stamp) != 0)
        abort();
    if (strcmp(kind, "mixed") == 0) {
        (void)fputs("{\"state\":\"landed\",\"terminal_recorded_at\":1794744000,"
                    "\"local\":\"b\",\"base\":\"base\",\"note\":\"n2\"}\n", f);
        dls_attempt_fixture(dls_attempts, "b-base.CCCCCC",
                            "step=alpha elapsed_ms=4000 cpu_user_us=1000000 "
                            "cpu_system_us=1000000\n");
    }
    stamp.actime = stamp.modtime =
        strcmp(kind, "duplicate_tie") == 0 ? 1794743999 : 1794744100;
    (void)snprintf(phase, sizeof(phase), "%s/a-base.BBBBBB/phases.txt", dls_attempts);
    if (utime(phase, &stamp) != 0)
        abort();
}

static void dls_repair_seed_single(FILE *f, const char *kind)
{
    (void)fputs("{\"state\":\"landed\",\"terminal_recorded_at\":1794744000,"
                "\"local\":\"a\",\"base\":\"base\",\"note\":\"n1\"}\n", f);
    if (strcmp(kind, "ambiguous") == 0)
        (void)fputs("{\"state\":\"landed\",\"terminal_recorded_at\":1794744000,"
                    "\"local\":\"a\",\"base\":\"base\",\"note\":\"n2\"}\n", f);
    if (strcmp(kind, "duplicates") == 0 || strcmp(kind, "duplicate_tie") == 0 ||
        strcmp(kind, "mixed") == 0)
        dls_repair_seed_retry(f, kind);
    else
        dls_attempt_fixture(dls_attempts, "a-base.AAAAAA",
                            "step=epsilon elapsed_ms=300 cpu_user_us=300000 cpu_system_us=0\n"
                            "step=delta elapsed_ms=300 cpu_user_us=300000 cpu_system_us=0\n");
}

static void dls_seed_index(FILE *f)
{
    (void)fputs("{\"seq\":10,\"state\":\"landed\",\"terminal_recorded_at\":1794744000,"
                "\"local\":\"a\",\"base\":\"base\",\"train_commit\":\"z\"}\n"
                "{\"seq\":20,\"state\":\"landed\",\"terminal_recorded_at\":1794744000,"
                "\"local\":\"a\",\"base\":\"base.more\"}\n"
                "{\"seq\":30,\"state\":\"landed\",\"terminal_recorded_at\":1794744000,"
                "\"local\":\"a\",\"base\":\"base\",\"train_commit\":\"a\"}\n", f);
    dls_attempt_fixture(dls_attempts, "a-base.more.BBBBBB", "step=beta elapsed_ms=20\n");
    dls_attempt_fixture(dls_attempts, "a-base.AAAAA", "step=short elapsed_ms=50\n");
    dls_attempt_fixture(dls_attempts, "a-base.AAAAAAA", "step=long elapsed_ms=70\n");
    dls_attempt_fixture(dls_attempts, "a-base.AAAAAA", "step=alpha elapsed_ms=30\n");
}

/* Copies of the independent review's three isolated ledgers and phase files. */
static void dls_repair_setup(const char *dir, const char *kind)
{
    char root[600], ledger[700];
    (void)snprintf(root, sizeof(root), "%s/%s", dir, kind);
    if (platform_directory_create(root, 0700) != 0)
        abort();
    (void)snprintf(dls_attempts, sizeof(dls_attempts), "%s/%s/attempts", dir, kind);
    if (platform_directory_create(dls_attempts, 0700) != 0)
        abort();
    (void)snprintf(ledger, sizeof(ledger), "%s/outcomes.jsonl", root);
    FILE *f = fopen(ledger, "wb");
    if (!f)
        abort();
    if (strcmp(kind, "index") == 0)
        dls_seed_index(f);
    else if (strcmp(kind, "shared") == 0 || strcmp(kind, "repeat") == 0 ||
        strcmp(kind, "train_retry") == 0)
        dls_repair_seed_shared(f, kind);
    else
        dls_repair_seed_single(f, kind);
    if (fclose(f) != 0)
        abort();
}

static void dls_repair_run(struct dls_call *c, const char *dir, const char *kind)
{
    char path[700];
    (void)snprintf(dls_attempts, sizeof(dls_attempts), "%s/%s/attempts", dir, kind);
    (void)snprintf(path, sizeof(path), "%s/%s/outcomes.jsonl", dir, kind);
    dls_run(c, path, 24);
}

static int dls_repair_shared(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: shared pair costs one physical attempt") {
        dls_repair_run(&c, dir, "shared");
        const struct json_value *a = dls_sub(&c, "attempts");
        const struct json_value *p = json_at(dls_sub(&c, "proof_steps"), 0);
        ASSERT_EQ(dls_int(a, "found"), 1);
        ASSERT_EQ(dls_int(a, "rows_attributed"), 2);
        ASSERT_EQ(dls_int(a, "proof_pairs_retried"), 0);
        ASSERT_EQ(dls_int(a, "proof_rows_unattributed_retried"), 0);
        ASSERT_EQ(dls_int(p, "rows"), 1);
        ASSERT(json_get_real(json_get(p, "elapsed_s")) == 1.5);
        ASSERT(json_get_real(json_get(p, "cpu_s")) == 0.5);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_repair_identity(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: missing identity remains unattributed") {
        dls_repair_run(&c, dir, "shared");
        const struct json_value *a = dls_sub(&c, "attempts");
        const struct json_value *seqs = json_get(a, "unattributed_seqs");
        ASSERT_EQ(dls_int(a, "landed_rows"), 3);
        ASSERT_EQ(dls_int(a, "rows_attributed"), 2);
        ASSERT_EQ(dls_int(a, "rows_unattributed"), 1);
        ASSERT_EQ((int)json_size(seqs), 1);
        ASSERT_EQ(json_get_int(json_at(seqs, 0)), 4);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_binding_order(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: newest sequence wins even when its train member sorts first") {
        dls_repair_run(&c, dir, "index");
        ASSERT(c.reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *a = dls_sub(&c, "attempts");
        const struct json_value *bindings = json_get(a, "bindings");
        ASSERT_EQ(dls_int(a, "found"), 2);
        ASSERT_EQ(dls_int(a, "rows_attributed"), 3);
        ASSERT_EQ((int)json_size(bindings), 2);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(bindings, 0), "newest")), "a-base.AAAAAA");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(bindings, 1), "newest")), "a-base.more.BBBBBB");
        ASSERT_EQ(dls_int(json_at(bindings, 0), "rows"), 2);
        ASSERT_EQ((int)json_size(dls_sub(&c, "proof_steps")), 2);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_repair_train(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: shared pair forms a train without train_group") {
        dls_repair_run(&c, dir, "shared");
        const struct json_value *t = dls_sub(&c, "trains");
        ASSERT_EQ(dls_int(t, "proofs"), 1);
        ASSERT_EQ(dls_int(t, "rows"), 3);
        ASSERT_EQ(dls_int(t, "rows_unattributed"), 1);
        ASSERT_EQ(dls_int(t, "median_rows_per_proof"), 2);
        ASSERT_EQ(dls_int(t, "max_rows_per_proof"), 2);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_repair_duplicates(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: retried pair has unknown proof cost and attribution") {
        dls_repair_run(&c, dir, "duplicates");
        const struct json_value *a = dls_sub(&c, "attempts");
        const struct json_value *b = json_at(json_get(a, "bindings"), 0);
        const struct json_value *p = dls_sub(&c, "proof_steps");
        ASSERT_EQ(dls_int(a, "found"), 2);
        ASSERT_EQ(dls_int(a, "rows_attributed"), 0);
        ASSERT_EQ(dls_int(a, "rows_unattributed"), 1);
        ASSERT_EQ(dls_int(a, "proof_pairs_retried"), 1);
        ASSERT_EQ(dls_int(a, "proof_rows_unattributed_retried"), 1);
        ASSERT_EQ(dls_int(a, "max_per_pair"), 2);
        ASSERT_EQ(dls_int(b, "attempts"), 2);
        ASSERT(dls_flag(b, "ambiguous"));
        ASSERT(json_get(b, "newest") && json_get(b, "newest")->type == JSON_NULL);
        ASSERT_EQ((int)json_size(p), 0);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_repair_repeat_member(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: repeated train member is not another task") {
        dls_repair_run(&c, dir, "repeat");
        const struct json_value *t = dls_sub(&c, "trains");
        ASSERT_EQ(dls_int(t, "proofs"), 1);
        ASSERT_EQ(dls_int(t, "rows"), 4);
        ASSERT_EQ(dls_int(t, "max_rows_per_proof"), 2);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "found"), 1);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "rows_attributed"), 3);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_repair_duplicate_tie(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: tied retry times leave row attribution and cost unknown") {
        dls_repair_run(&c, dir, "duplicate_tie");
        const struct json_value *a = dls_sub(&c, "attempts");
        const struct json_value *b = json_at(json_get(a, "bindings"), 0);
        const struct json_value *p = dls_sub(&c, "proof_steps");
        ASSERT_EQ(dls_int(a, "found"), 2);
        ASSERT_EQ(dls_int(a, "rows_attributed"), 0);
        ASSERT_EQ(dls_int(a, "rows_unattributed"), 1);
        ASSERT(dls_flag(b, "ambiguous"));
        ASSERT(json_get(b, "newest") && json_get(b, "newest")->type == JSON_NULL);
        ASSERT_EQ(dls_int(a, "proof_pairs_retried"), 1);
        ASSERT_EQ(dls_int(a, "proof_rows_unattributed_retried"), 1);
        ASSERT_EQ((int)json_size(p), 0);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_repair_train_retry(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: every member of a retried train is unattributed") {
        dls_repair_run(&c, dir, "train_retry");
        const struct json_value *a = dls_sub(&c, "attempts");
        const struct json_value *b = json_at(json_get(a, "bindings"), 0);
        const struct json_value *t = dls_sub(&c, "trains");
        ASSERT_EQ(dls_int(a, "found"), 2);
        ASSERT_EQ(dls_int(a, "rows_attributed"), 0);
        ASSERT_EQ(dls_int(a, "rows_unattributed"), 3);
        ASSERT_EQ(dls_int(a, "proof_pairs_retried"), 1);
        ASSERT_EQ(dls_int(a, "proof_rows_unattributed_retried"), 2);
        ASSERT_EQ(dls_int(b, "attempts"), 2);
        ASSERT(dls_flag(b, "ambiguous"));
        ASSERT_EQ((int)json_size(dls_sub(&c, "proof_steps")), 0);
        ASSERT_EQ(dls_int(t, "proofs"), 0);
        ASSERT_EQ(dls_int(t, "rows_unattributed"), 3);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_repair_mixed_retry(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: retried pair does not pollute unique proof costs") {
        dls_repair_run(&c, dir, "mixed");
        const struct json_value *a = dls_sub(&c, "attempts");
        const struct json_value *p = dls_sub(&c, "proof_steps");
        ASSERT_EQ(dls_int(a, "found"), 3);
        ASSERT_EQ(dls_int(a, "rows_attributed"), 1);
        ASSERT_EQ(dls_int(a, "rows_unattributed"), 1);
        ASSERT_EQ(dls_int(a, "proof_pairs_retried"), 1);
        ASSERT_EQ(dls_int(a, "proof_rows_unattributed_retried"), 1);
        ASSERT_EQ((int)json_size(p), 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(p, 0), "step")), "alpha");
        ASSERT_EQ(dls_int(json_at(p, 0), "rows"), 1);
        ASSERT(json_get_real(json_get(json_at(p, 0), "elapsed_s")) == 4.0);
        ASSERT(json_get_real(json_get(json_at(p, 0), "cpu_s")) == 2.0);
        ASSERT(strstr(json_get_str(dls_sub(&c, "screen")), "alpha 4.000 s/attempt") != NULL);
        ASSERT_EQ(dls_int(dls_sub(&c, "trains"), "proofs"), 1);
        ASSERT_EQ(dls_int(dls_sub(&c, "trains"), "rows_unattributed"), 1);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_repair_ambiguous_member(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: missing task identities do not invent train size") {
        dls_repair_run(&c, dir, "ambiguous");
        const struct json_value *t = dls_sub(&c, "trains");
        ASSERT_EQ(dls_int(t, "proofs"), 1);
        ASSERT_EQ(dls_int(t, "measured_proofs"), 0);
        ASSERT_EQ(dls_int(t, "membership_unknown_proofs"), 1);
        ASSERT(json_get(t, "max_rows_per_proof") &&
               json_get(t, "max_rows_per_proof")->type == JSON_NULL);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_repair_allocation(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: failed identity allocation cannot erase an accounting error") {
        zcl_alloc_fault_fail_next("dev_land_stats_attempt");
        dls_repair_run(&c, dir, "shared");
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "INVALID_INPUT");
        dls_end(&c);
        PASS();
    }
    TEST("land.stats: a failed bindings allocation is a typed refusal") {
        zcl_alloc_fault_fail_next("dev_land_stats_bindings");
        dls_repair_run(&c, dir, "shared");
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "INVALID_INPUT");
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int dls_repair_wait(const char *dir)
{
    int failures = 0;
    struct dls_call c;
    TEST("land.stats: no wait samples are unknown and ties sort by name") {
        dls_repair_run(&c, dir, "tie");
        const struct json_value *q = dls_sub(&c, "queue_wait");
        const struct json_value *p = dls_sub(&c, "proof_steps");
        ASSERT_EQ(dls_int(q, "rows"), 0);
        ASSERT(json_get(q, "median_s") && json_get(q, "median_s")->type == JSON_NULL);
        ASSERT(json_get(q, "p90_s") && json_get(q, "p90_s")->type == JSON_NULL);
        ASSERT(strstr(json_get_str(dls_sub(&c, "screen")), "queue wait: unknown") != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(p, 0), "step")), "delta");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(p, 1), "step")), "epsilon");
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

/* Four named notes and two anonymous rows around DLS_NOW (2026-11-15T12:00Z).
 * alpha failed at 08:10 and landed on a retry at 09:20: a retry, 80 min
 * lead. beta landed first time, 5 min. gamma failed and never landed.
 * delta failed three days before the window and landed on a retry at 11:55:
 * a retry today with a three-day lead. The anonymous rows count in totals
 * only. */
static void dls_first_pass_fixture(const char *path)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        abort();
    (void)fprintf(f, "{\"state\":\"failed\",\"ts\":\"2026-11-12T12:00:00Z\","
                  "\"terminal_recorded_at\":%lld,\"note\":\"delta\"}\n",
                  DLS_NOW - 3 * 86400 + 600);
    (void)fprintf(f, "{\"state\":\"failed\",\"ts\":\"2026-11-15T08:00:00Z\","
                  "\"terminal_recorded_at\":%lld,\"note\":\"alpha\"}\n", DLS_NOW - 13800);
    (void)fprintf(f, "{\"state\":\"landed\",\"ts\":\"2026-11-15T09:00:00Z\","
                  "\"terminal_recorded_at\":%lld,\"note\":\"alpha\"}\n", DLS_NOW - 9600);
    (void)fprintf(f, "{\"state\":\"landed\",\"ts\":\"2026-11-15T10:00:00Z\","
                  "\"terminal_recorded_at\":%lld,\"note\":\"beta\"}\n", DLS_NOW - 6900);
    (void)fprintf(f, "{\"state\":\"failed\",\"ts\":\"2026-11-15T10:30:00Z\","
                  "\"terminal_recorded_at\":%lld,\"note\":\"gamma\"}\n", DLS_NOW - 4800);
    (void)fprintf(f, "{\"state\":\"landed\",\"ts\":\"2026-11-15T11:00:00Z\","
                  "\"terminal_recorded_at\":%lld,\"note\":\"delta\"}\n", DLS_NOW - 300);
    (void)fprintf(f, "{\"state\":\"failed\",\"terminal_recorded_at\":%lld}\n", DLS_NOW - 100);
    (void)fprintf(f, "{\"state\":\"landed\",\"terminal_recorded_at\":%lld}\n", DLS_NOW - 50);
    if (fclose(f) != 0)
        abort();
}

static int dls_first_pass(const char *dir)
{
    int failures = 0;
    char ledger[600];
    struct dls_call c;
    const struct json_value *t, *n, *fp;
    const char *screen;
    (void)snprintf(ledger, sizeof(ledger), "%s/first-pass.jsonl", dir);
    dls_first_pass_fixture(ledger);
    TEST("land.stats: first pass and lead time read each note as one submission") {
        dls_run(&c, ledger, 24);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        /* delta's first row ended before the window: a retry today, not a row today. */
        t = dls_sub(&c, "totals");
        ASSERT_EQ(dls_int(t, "landed"), 4);
        ASSERT_EQ(dls_int(t, "failed"), 3);
        n = dls_sub(&c, "notes");
        ASSERT_EQ(dls_int(n, "distinct"), 4);
        ASSERT_EQ(dls_int(n, "repeated"), 1);
        ASSERT_EQ(dls_int(n, "rows_in_repeated"), 2);
        fp = dls_sub(&c, "first_pass");
        ASSERT_EQ(dls_int(fp, "notes"), 4);
        ASSERT_EQ(dls_int(fp, "landed_first"), 1);
        ASSERT_EQ(dls_int(fp, "permille"), 250);
        ASSERT_EQ(dls_int(fp, "unlanded"), 1);
        /* beta 300 s, alpha 4800 s, delta 258900 s; gamma landed no row. */
        ASSERT_EQ(dls_int(fp, "lead_rows"), 3);
        ASSERT_EQ(dls_int(fp, "lead_median_s"), 4800);
        screen = json_get_str(dls_sub(&c, "screen"));
        ASSERT(strstr(screen, "first pass: 1 of 4 notes (250 permille), unlanded 1; "
                      "lead to main median 4800 s over 3 notes\n") != NULL);
        dls_end(&c);
        PASS();
    }
    TEST("land.stats: a note first submitted before the window is a retry inside it") {
        /* One hour back holds only delta's retry and the anonymous rows. */
        dls_run(&c, ledger, 1);
        fp = dls_sub(&c, "first_pass");
        ASSERT_EQ(dls_int(fp, "notes"), 1);
        ASSERT_EQ(dls_int(fp, "landed_first"), 0);
        ASSERT_EQ(dls_int(fp, "permille"), 0);
        ASSERT_EQ(dls_int(fp, "unlanded"), 0);
        ASSERT_EQ(dls_int(fp, "lead_rows"), 1);
        ASSERT_EQ(dls_int(fp, "lead_median_s"), 258900);
        dls_end(&c);
        PASS();
    }
    TEST("land.stats: no named note leaves the yield and the lead unmeasured") {
        char empty[600];
        FILE *f;
        (void)snprintf(empty, sizeof(empty), "%s/first-pass-empty.jsonl", dir);
        f = fopen(empty, "wb");
        ASSERT(f != NULL);
        (void)fclose(f);
        dls_run(&c, empty, 24);
        fp = dls_sub(&c, "first_pass");
        ASSERT_EQ(dls_int(fp, "notes"), 0);
        ASSERT(json_get(fp, "permille")->type == JSON_NULL);
        ASSERT(json_get(fp, "lead_median_s")->type == JSON_NULL);
        ASSERT(json_get(fp, "lead_p99_s") && json_get(fp, "lead_p99_s")->type == JSON_NULL);
        dls_end(&c);
        PASS();
    }
    TEST("land.stats: a failed note allocation is a typed refusal on every label") {
        static const char *const labels[] = {"dev_land_stats_note_row", "dev_land_stats_note",
                                             "dev_land_stats_leads"};
        for (size_t i = 0; i < sizeof labels / sizeof labels[0]; i++) {
            zcl_alloc_fault_fail_next(labels[i]);
            dls_run(&c, ledger, 24);
            ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_FAILED);
            ASSERT_STR_EQ(c.reply.error.code, "INVALID_INPUT");
            dls_end(&c);
        }
        zcl_alloc_fault_clear();
        PASS();
    }
_test_next:;
    return failures;
}

/* Every capped list full at once: the reply must still serialize inside the
 * leaf's declared budget, and the binding sample must be the newest pairs.
 * The fixture writes every field at its widest: 31 day rows, 33 failure
 * rows of full-width phase and dimension (32 kept), 200 proof pairs each
 * with one attempt directory of 32 maximal step names, and 140 landed rows
 * without a proof identity (with the day rows 171 unknown seqs: 128 kept,
 * 43 omitted). A 33rd step name is refused, never summed smaller. */
/* One archived r2gate run under root, in the shape r2gate writes: the make
 * verdict (rc and arguments), the source identity (commit and tree are git
 * object ids, 40 lowercase hex each) and, when suite is not NULL, the suite
 * verdict verbatim. */
static void dls_matrix_run_fixture(const char *root, const char *run, const char *rc,
                                   const char *args, const char *commit,
                                   const char *suite)
{
    char dir[900], path[1000], tree[41];
    FILE *f;
    (void)snprintf(tree, sizeof(tree), "f%.39s", commit);
    (void)snprintf(dir, sizeof(dir), "%s/%s", root, run);
    if (platform_directory_create(dir, 0700) != 0)
        abort();
    (void)snprintf(dir, sizeof(dir), "%s/%s/archive", root, run);
    if (platform_directory_create(dir, 0700) != 0)
        abort();
    (void)snprintf(path, sizeof(path), "%s/job-verdict.txt", dir);
    f = fopen(path, "wb");
    if (!f || fprintf(f, "make_rc=%s\narguments:\n%s\n", rc, args) < 0 || fclose(f) != 0)
        abort();
    (void)snprintf(path, sizeof(path), "%s/source-identity.txt", dir);
    f = fopen(path, "wb");
    if (!f || fprintf(f, "commit=%s\ntree=%s\n", commit, tree) < 0 || fclose(f) != 0)
        abort();
    if (!suite)
        return;
    (void)snprintf(path, sizeof(path), "%s/test-verdict.json", dir);
    f = fopen(path, "wb");
    if (!f || fprintf(f, "%s", suite) < 0 || fclose(f) != 0)
        abort();
}

enum { DLS_B_PAIRS = 200, DLS_B_UNATTR = 140, DLS_B_STEPS = 32, DLS_B_DAYS = 31, DLS_B_RUNS = 9 };

/* names step records with the widest name and numbers the reader takes. */
static void dls_budget_phases(char *out, size_t cap, int names)
{
    out[0] = '\0';
    for (int i = 0; i < names; i++) {
        size_t len = strlen(out);
        (void)snprintf(out + len, cap - len,
                       "step=%06d-%055d elapsed_ms=18446744073709551 "
                       "cpu_user_us=1844674407370955 cpu_system_us=1844674407370955\n", i, i);
    }
}

/* Writes budget.jsonl and budget-attempts/ under dir: every field at its
 * widest. Returns the newest pair's attempt directory in name and its key
 * in newest. */
static void dls_budget_fixture(const char *dir, char *name, size_t name_cap,
                               char *newest, size_t newest_cap)
{
    char ledger[600], root[600], phases[8192];
    const long long start = DLS_NOW - 720LL * 3600;
    FILE *fp;

    (void)snprintf(root, sizeof(root), "%s/budget-attempts", dir);
    if (platform_directory_create(root, 0700) != 0)
        abort();
    (void)snprintf(ledger, sizeof(ledger), "%s/budget.jsonl", dir);
    fp = fopen(ledger, "wb");
    if (!fp)
        abort();
    dls_budget_phases(phases, sizeof(phases), DLS_B_STEPS);
    for (int i = 0; i < DLS_B_DAYS; i++) {
        long long end = start + (long long)i * 86400;
        (void)fprintf(fp,
            "{\"seq\":%lld,\"ts\":\"2026-10-16T00:00:00Z\",\"state\":\"landed\","
            "\"started\":%lld,\"terminal_recorded_at\":%lld,\"detail\":\"x\"}\n",
            9223372036854775000LL + i, end - 500000, end);
    }
    for (int i = 0; i < 33; i++) {
        char phase[24], dim[64];
        long long end = start + 7200 + i;
        (void)snprintf(phase, sizeof(phase), "phase-%017d", i);
        (void)snprintf(dim, sizeof(dim), "dimension-%012d-%040d", i, i);
        (void)fprintf(fp,
            "{\"seq\":%d,\"state\":\"failed\",\"phase\":\"%s\",\"dimension\":\"%s\","
            "\"started\":%lld,\"terminal_recorded_at\":%lld}\n",
            995000 + i, phase, dim, end - 900, end);
    }
    for (int i = 0; i < DLS_B_PAIRS; i++) {
        char local[41], base[65];
        long long end = start + 10000 + i * 10;
        (void)snprintf(local, sizeof(local), "%010x%010x%010x%010x",
                       i, i * 7 + 1, i * 13 + 5, i + 2026);
        (void)snprintf(base, sizeof(base), "%016llx%016llx%016llx%016llx",
                       (unsigned long long)i, (unsigned long long)i * 3 + 1,
                       (unsigned long long)i * 5 + 2, (unsigned long long)i * 11 + 3);
        (void)fprintf(fp,
            "{\"seq\":%d,\"state\":\"landed\",\"local\":\"%s\",\"base\":\"%s\","
            "\"started\":%lld,\"terminal_recorded_at\":%lld}\n",
            900000 + i, local, base, end - 3000, end);
        (void)snprintf(name, name_cap, "%s-%s.AbC123", local, base);
        dls_attempt_fixture(root, name, phases);
        (void)snprintf(newest, newest_cap, "%s-%s.", local, base);
    }
    for (int i = 0; i < DLS_B_UNATTR; i++) {
        long long end = start + 20000 + i * 10;
        (void)fprintf(fp,
            "{\"seq\":%lld,\"state\":\"landed\",\"started\":%lld,"
            "\"terminal_recorded_at\":%lld}\n",
            9223372036854774000LL + i, end - 300, end);
    }
    if (fclose(fp) != 0)
        abort();
}

/* Nine full runs at the widest under budget-r2gate: eight failing groups
 * of 128 digits each; the ninth is the newest and the one reported. */
static void dls_budget_custody(const char *dir)
{
    char root[600], commit[41], suite[2048], groups[2048], name[160];
    (void)snprintf(root, sizeof(root), "%s/budget-r2gate", dir);
    if (platform_directory_create(root, 0700) != 0)
        abort();
    groups[0] = '\0';
    for (int i = 0; i < 8; i++) {
        size_t len = strlen(groups);
        (void)snprintf(name, sizeof(name), "%0128d", i);
        (void)snprintf(groups + len, sizeof(groups) - len, "%s\"%s\"", i ? "," : "", name);
    }
    for (int i = 0; i < DLS_B_RUNS; i++) {
        (void)snprintf(commit, sizeof(commit), "%010x%010x%010x%010x", i, i, i, i);
        (void)snprintf(suite, sizeof(suite),
            "{\"schema\":\"zcl.test_verdict.v1\",\"mode\":\"cold\",\"groups_total\":1727,"
            "\"groups_ran\":1710,\"groups_cached\":0,\"self_skips\":19,\"groups_failed\":8,"
            "\"failed_groups\":[%s],\"failed_groups_truncated\":false,\"ended_unix\":%lld}",
            groups, (long long)DLS_NOW - 60 * (DLS_B_RUNS - i));
        (void)snprintf(name, sizeof(name), "run.%08x", i);
        dls_matrix_run_fixture(root, name, i == DLS_B_RUNS - 1 ? "1" : "0",
                               "-j28\ntest-parallel", commit, suite);
    }
}

enum { DLS_DENSE_COPIES = 3996 };

static int64_t dls_budget_dense(const char *ledger, int64_t *top_slot)
{
    const long long start = DLS_NOW - 720LL * 3600;
    int64_t added = 0;
    FILE *fp = fopen(ledger, "ab");
    if (!fp)
        abort();
    *top_slot = 900;
    for (int i = 0; i < 32; i++) {
        char phase[24], dim[64];
        (void)snprintf(phase, sizeof(phase), "phase-%017d", i);
        (void)snprintf(dim, sizeof(dim), "dimension-%012d-%040d", i, i);
        for (int j = 0; j < DLS_DENSE_COPIES; j++) {
            int day = j % DLS_B_DAYS;
            long long end = start + (long long)day * 86400 +
                            (day == DLS_B_DAYS - 1 ? 0 : 7200 + i);
            int64_t duration = end - 1;
            (void)fprintf(fp,
                "{\"seq\":%d,\"state\":\"failed\",\"phase\":\"%s\",\"dimension\":\"%s\","
                "\"started\":1,\"terminal_recorded_at\":%lld}\n",
                8000000 + i * DLS_DENSE_COPIES + j, phase, dim, end);
            added += duration;
            if (i == 31)
                *top_slot += duration;
        }
    }
    if (fclose(fp) != 0)
        abort();
    return added;
}

static int dls_budget_case(const char *dir)
{
    char ledger[600], root[600], name[200] = {0}, newest[200] = {0}, phases[8192], path[1200];
    struct dls_call c;
    const struct json_value *bindings;
    size_t bytes, n;
    int failures = 0;
    FILE *fp;

    dls_budget_fixture(dir, name, sizeof(name), newest, sizeof(newest));
    dls_budget_custody(dir);
    (void)snprintf(ledger, sizeof(ledger), "%s/budget.jsonl", dir);
    (void)snprintf(root, sizeof(root), "%s/budget-attempts", dir);
    (void)snprintf(dls_attempts, sizeof(dls_attempts), "%s", root);
    (void)snprintf(dls_r2gate, sizeof(dls_r2gate), "%s/budget-r2gate", dir);

    TEST("land.stats: every capped list full, the reply fits its budget") {
        dls_run(&c, ledger, 720);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        bytes = json_write(&c.reply.data, NULL, 0);
        ASSERT(bytes > 0);
        if (!c.request.spec || !c.request.spec->budget_bytes) {
            printf("land.stats: the leaf declares no budget\n");
            ASSERT(false);
        }
        if (bytes > (size_t)c.request.spec->budget_bytes)
            printf("land.stats: %zu bytes serialized, budget %zu\n", bytes,
                   (size_t)c.request.spec->budget_bytes);
        ASSERT(bytes <= (size_t)c.request.spec->budget_bytes);
        ASSERT_EQ((int)json_size(dls_sub(&c, "days")), DLS_B_DAYS);
        ASSERT_EQ((int)json_size(dls_sub(&c, "failures_by")), 32);
        bindings = json_get(dls_sub(&c, "attempts"), "bindings");
        ASSERT(bindings && bindings->type == JSON_ARR);
        n = json_size(bindings);
        /* About 245 bytes a row inside LS_BINDING_BYTES: a sample, and
         * every one not shown is counted. */
        ASSERT(n >= 16 && n <= 28);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "bindings_omitted"),
                  DLS_B_PAIRS - (int)n);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(bindings, 0), "pair_prefix")), newest);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(bindings, 0), "newest")),
                      name);
        ASSERT_EQ(dls_int(json_at(bindings, 0), "rows"), 1);
        ASSERT_EQ(dls_int(json_at(bindings, 0), "attempts"), 1);
        ASSERT_EQ(dls_int(json_at(bindings, n - 1), "attempts"), 1);
        ASSERT(strlen(json_get_str(json_get(json_at(bindings, n - 1), "newest"))) == 112);
        ASSERT_EQ((int)json_size(json_get(dls_sub(&c, "attempts"), "unattributed_seqs")), 128);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "unattributed_seqs_omitted"),
                  DLS_B_DAYS + DLS_B_UNATTR - 128);
        ASSERT_EQ(dls_int(dls_sub(&c, "attempts"), "rows_unattributed"),
                  DLS_B_DAYS + DLS_B_UNATTR);
        ASSERT_EQ((int)json_size(dls_sub(&c, "proof_steps")), DLS_B_STEPS);
        ASSERT(strlen(json_get_str(dls_sub(&c, "screen"))) > 0);
        ASSERT_EQ(dls_int(dls_sub(&c, "matrix"), "full_runs"), DLS_B_RUNS);
        ASSERT_EQ((int)json_size(json_get(dls_sub(&c, "matrix"), "recent")), 8);
        ASSERT_EQ((int)json_size(json_get(json_get(dls_sub(&c, "matrix"), "latest"),
                                          "failed_groups")), 8);
        dls_end(&c);
        PASS();
        printf("   worst case %zu of %zu budget bytes, %zu bindings shown\n", bytes,
               (size_t)c.request.spec->budget_bytes, n);
    }

    TEST("land.stats: dense ledger serializes within the real command budget") {
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(reg, DLS_PATH, NULL);
        struct zcl_command_context ctx = {
            .registry = reg, .operator_lane = "dev",
            .granted_capabilities = UINT64_MAX,
            .authority_ceiling = ZCL_COMMAND_AUTH_OWNER, .dev_build = true};
        struct json_value input, doc;
        enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_INTERNAL;
        char wire[32769], top_dim[64];
        int64_t top_slot;
        int64_t added = dls_budget_dense(ledger, &top_slot);
        size_t len;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "outcomes", ledger);
        (void)json_push_kv_str(&input, "attempts", dls_attempts);
        (void)json_push_kv_str(&input, "r2gate", dls_r2gate);
        (void)json_push_kv_int(&input, "now", DLS_NOW);
        (void)json_push_kv_int(&input, "hours", 720);
        ASSERT(spec && spec->budget_bytes == 32768);
        struct zcl_command_spec executable = *spec;
        executable.availability = ZCL_COMMAND_READY;
        executable.compat_target = "";
        executable.handler = zcl_native_handle_dev_land_stats;
        len = zcl_command_registry_execute_json(reg, &executable, &ctx, &input, true,
            "dev.land.stats", "normal", 0, 0, NULL, wire, sizeof(wire), &exit_code);
        json_free(&input);
        ASSERT(len > 0 && len < sizeof(wire));
        ASSERT(len <= (size_t)spec->budget_bytes);
        json_init(&doc);
        ASSERT(json_read(&doc, wire, len));
        if (!dls_flag(&doc, "ok"))
            printf("land.stats: dense serializer refused: %s\n",
                   json_get_str(json_get(json_get(&doc, "error"), "code")));
        ASSERT(dls_flag(&doc, "ok"));
        const struct json_value *data = json_get(&doc, "data");
        const struct json_value *totals = json_get(data, "totals");
        const struct json_value *days = json_get(data, "days");
        const struct json_value *fails = json_get(data, "failures_by");
        const struct json_value *duration = json_get(data, "landed_duration");
        ASSERT_EQ(dls_int(totals, "landed"), 371);
        ASSERT_EQ(dls_int(totals, "failed"), 33 + 32 * DLS_DENSE_COPIES);
        ASSERT_EQ(dls_int(totals, "busy_s"), 16171700 + added);
        ASSERT_EQ(dls_int(json_get(data, "source"), "rows_read"),
                  404 + 32 * DLS_DENSE_COPIES);
        ASSERT_EQ(dls_int(duration, "n"), 371);
        ASSERT_EQ(dls_int(duration, "median_s"), 3000);
        ASSERT_EQ(dls_int(duration, "p90_s"), 3000);
        ASSERT(dls_flag(data, "truncated"));
        ASSERT(dls_flag(data, "screen_truncated"));
        json_free(&doc);

        dls_run(&c, ledger, 720);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        bytes = json_write(&c.reply.data, NULL, 0);
        ASSERT(bytes > 1024);
        c.request.success_data_budget_provided = true;
        c.request.success_data_budget = bytes - 1024;
        zcl_command_reply_free(&c.reply);
        zcl_command_reply_init(&c.reply, "zcl.land_stats.v1");
        zcl_native_handle_dev_land_stats(&c.request, &c.reply);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_write(&c.reply.data, NULL, 0) <= c.request.success_data_budget);
        data = &c.reply.data;
        days = json_get(data, "days");
        fails = json_get(data, "failures_by");
        ASSERT(dls_flag(data, "screen_truncated"));
        ASSERT(dls_int(data, "days_omitted") > 0);
        ASSERT(dls_int(data, "failures_omitted") > 0);
        ASSERT(json_size(days) > 0 && json_size(days) <= (size_t)DLS_B_DAYS);
        ASSERT_EQ(dls_int(data, "days_omitted"),
                  DLS_B_DAYS - (int)json_size(days));
        ASSERT_STR_EQ(json_get_str(json_get(json_at(days, json_size(days) - 1), "day")),
                      "2026-11-15");
        ASSERT(json_size(fails) > 0 && json_size(fails) <= 32);
        ASSERT_EQ(dls_int(data, "failures_omitted"), 32 - (int)json_size(fails));
        (void)snprintf(top_dim, sizeof(top_dim), "dimension-%012d-%040d", 31, 31);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(fails, 0), "dimension")), top_dim);
        ASSERT_EQ(dls_int(json_at(fails, 0), "slot_s"), top_slot);
        dls_end(&c);
        PASS();
        printf("   dense case %zu of %zu wire bytes\n", len,
               (size_t)spec->budget_bytes);
    }

    /* A 33rd step name cannot be summed: the reading is refused. The newest
     * pair's file is rewritten in place. */
    dls_budget_phases(phases, sizeof(phases), DLS_B_STEPS + 1);
    (void)snprintf(path, sizeof(path), "%s/%s/phases.txt", root, name);
    fp = fopen(path, "wb");
    if (!fp || fputs(phases, fp) < 0 || fclose(fp) != 0)
        abort();

    TEST("land.stats: a step vocabulary past the cap is refused, not summed smaller") {
        dls_run(&c, ledger, 720);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "ATTEMPT_UNREADABLE");
        dls_end(&c);
        PASS();
    }
    (void)snprintf(dls_attempts, sizeof(dls_attempts), "%s/attempts", dir);
    (void)snprintf(dls_r2gate, sizeof(dls_r2gate), "%s/r2gate-absent", dir);
_test_next:;
    return failures;
}

static int dls_matrix_case(const char *dir)
{
    char root[600], path[700], ledger[600];
    struct dls_call c;
    const struct json_value *m, *latest, *recent, *failed;
    const char *c1 = "1111111111111111111111111111111111111111";
    const char *c2 = "2222222222222222222222222222222222222222";
    const char *c3 = "3333333333333333333333333333333333333333";
    const char *c4 = "4444444444444444444444444444444444444444";
    const char *c6 = "6666666666666666666666666666666666666666";
    int failures = 0;

    (void)snprintf(root, sizeof(root), "%s/r2gate", dir);
    (void)snprintf(ledger, sizeof(ledger), "%s/outcomes.jsonl", dir);
    if (platform_directory_create(root, 0700) != 0)
        abort();
    /* full and passed */
    dls_matrix_run_fixture(root, "run.Aaaaaaa1", "0", "-j28\ntest-parallel", c1,
        "{\"schema\":\"zcl.test_verdict.v1\",\"mode\":\"cold\",\"groups_total\":1727,"
        "\"groups_ran\":1710,\"groups_cached\":0,\"self_skips\":19,\"groups_failed\":0,"
        "\"failed_groups\":[],\"failed_groups_truncated\":false,\"ended_unix\":2000}");
    /* one group only: not a matrix verdict, however green */
    dls_matrix_run_fixture(root, "run.Bbbbbbb2", "0",
        "-j28\ntest-parallel\nTEST_PARALLEL_ARGS=--exact=test_x", c2,
        "{\"groups_failed\":0,\"ended_unix\":9000}");
    /* another target */
    dls_matrix_run_fixture(root, "run.Ccccccc3", "0", "-j28\nlint", c3, NULL);
    /* full, failed, the newest */
    dls_matrix_run_fixture(root, "run.Ddddddd4", "1", "-j28\ntest-parallel", c4,
        "{\"mode\":\"cold\",\"groups_total\":1727,\"groups_ran\":1710,\"groups_cached\":0,"
        "\"groups_failed\":2,\"failed_groups\":[\"test_a\",\"test_b\"],"
        "\"failed_groups_truncated\":false,\"ended_unix\":3000}");
    /* make returned 0 with no suite verdict: counted, neither passed nor failed */
    dls_matrix_run_fixture(root, "run.Fffffff6", "0", "test-parallel", c6, NULL);
    /* a run that never archived, and a directory that is not a run */
    (void)snprintf(path, sizeof(path), "%s/run.Eeeeeee5", root);
    if (platform_directory_create(path, 0700) != 0)
        abort();
    (void)snprintf(path, sizeof(path), "%s/detach.12345678", root);
    if (platform_directory_create(path, 0700) != 0)
        abort();
    (void)snprintf(dls_r2gate, sizeof(dls_r2gate), "%s", root);

    TEST("land.stats: the matrix block reads r2gate custody, newest full run first") {
        dls_run(&c, ledger, 24);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        m = dls_sub(&c, "matrix");
        ASSERT(dls_flag(m, "readable"));
        ASSERT_EQ(dls_int(m, "runs"), 6);
        ASSERT_EQ(dls_int(m, "with_verdict"), 5);
        ASSERT_EQ(dls_int(m, "full_runs"), 3);
        ASSERT_EQ(dls_int(m, "full_passed"), 1);
        ASSERT_EQ(dls_int(m, "full_failed"), 1);
        latest = json_get(m, "latest");
        ASSERT_STR_EQ(json_get_str(json_get(latest, "run")), "run.Ddddddd4");
        ASSERT_STR_EQ(json_get_str(json_get(latest, "commit")), c4);
        ASSERT(strlen(json_get_str(json_get(latest, "tree"))) == 40);
        {
            char want[41];
            (void)snprintf(want, sizeof(want), "f%.39s", c4);
            ASSERT_STR_EQ(json_get_str(json_get(latest, "tree")), want);
        }
        ASSERT_STR_EQ(json_get_str(json_get(latest, "verdict")), "fail");
        ASSERT_STR_EQ(json_get_str(json_get(latest, "mode")), "cold");
        ASSERT_EQ(dls_int(latest, "groups_failed"), 2);
        ASSERT_EQ(dls_int(latest, "groups_ran"), 1710);
        ASSERT_EQ(dls_int(latest, "groups_total"), 1727);
        ASSERT_EQ(dls_int(latest, "make_rc"), 1);
        ASSERT_EQ(dls_int(latest, "ended_unix"), 3000);
        ASSERT_EQ(dls_int(latest, "age_s"), DLS_NOW - 3000);
        ASSERT(json_get(latest, "self_skips") && json_get(latest, "self_skips")->type == JSON_NULL);
        ASSERT(!dls_flag(latest, "failed_groups_truncated"));
        failed = json_get(latest, "failed_groups");
        ASSERT(failed && failed->type == JSON_ARR);
        ASSERT_EQ((int)json_size(failed), 2);
        ASSERT_STR_EQ(json_get_str(json_at(failed, 0)), "test_a");
        ASSERT_STR_EQ(json_get_str(json_at(failed, 1)), "test_b");
        recent = json_get(m, "recent");
        ASSERT(recent && recent->type == JSON_ARR);
        ASSERT_EQ((int)json_size(recent), 3);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(recent, 0), "run")), "run.Ddddddd4");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(recent, 1), "run")), "run.Aaaaaaa1");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(recent, 2), "run")), "run.Fffffff6");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(recent, 2), "verdict")), "none");
        ASSERT(json_get(json_at(recent, 2), "ended_unix")->type == JSON_NULL);
        ASSERT(json_get(json_at(recent, 2), "groups_failed")->type == JSON_NULL);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(recent, 1), "verdict")), "pass");
        ASSERT(strstr(json_get_str(dls_sub(&c, "screen")),
                      "strict matrix: cold FAIL at 4444444444 (") != NULL);
        dls_end(&c);
        PASS();
    }
    TEST("land.stats: absent r2gate custody is said in the block, never a refusal") {
        (void)snprintf(dls_r2gate, sizeof(dls_r2gate), "%s/r2gate-absent", dir);
        dls_run(&c, ledger, 24);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        m = dls_sub(&c, "matrix");
        ASSERT(!dls_flag(m, "readable"));
        ASSERT_EQ(dls_int(m, "runs"), 0);
        ASSERT(json_get(m, "latest") && json_get(m, "latest")->type == JSON_NULL);
        ASSERT(json_get(m, "recent") && json_size(json_get(m, "recent")) == 0);
        ASSERT(strstr(json_get_str(dls_sub(&c, "screen")),
                      "strict matrix: r2gate custody unreadable") != NULL);
        dls_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

int test_land_stats(void);
int test_land_stats(void)
{
    int failures = 0;
    char dir[512], ledger[600], v2[600];
    test_make_tmpdir(dir, sizeof(dir), "land_stats", "rig");
    (void)snprintf(dls_attempts, sizeof(dls_attempts), "%s/attempts", dir);
    (void)snprintf(dls_r2gate, sizeof(dls_r2gate), "%s/r2gate-absent", dir);
    if (platform_directory_create(dls_attempts, 0700) != 0)
        abort();
    dls_attempt_fixture(dls_attempts, "a-base.AAAAAA",
                        "step=alpha elapsed_ms=1500 cpu_user_us=300000 cpu_system_us=200000\n"
                        "step=beta elapsed_ms=1000 cpu_user_us=200000 cpu_system_us=50000\n"
                        "step=delta elapsed_ms=100 cpu_user_us=100000 cpu_system_us=0\n");
    dls_attempt_fixture(dls_attempts, "b-base.BBBBBB",
                        "step=alpha elapsed_ms=2000 cpu_user_us=500000 cpu_system_us=500000\n"
                        "step=beta elapsed_ms=500 cpu_user_us=300000 cpu_system_us=200000\n"
                        "step=epsilon elapsed_ms=100 cpu_user_us=100000 cpu_system_us=0\n");
    dls_attempt_fixture(dls_attempts, "c-base.CCCCCC",
                        "step=gamma elapsed_ms=3000 cpu_user_us=1000000 cpu_system_us=1000000\n"
                        "step=beta elapsed_ms=500 cpu_user_us=200000 cpu_system_us=50000\n"
                        "step=epsilon elapsed_ms=200 cpu_user_us=200000 cpu_system_us=0\n");
    (void)snprintf(ledger, sizeof(ledger), "%s/outcomes.jsonl", dir);
    (void)snprintf(v2, sizeof(v2), "%s/v2.jsonl", dir);
    dls_fixture(ledger);
    struct dls_call c;
    dls_run(&c, ledger, 24);
    size_t bytes = json_write(&c.reply.data, NULL, 0);
    TEST("land.stats: caller allowance applies to serialized report bytes") {
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT(bytes > 1);
        c.request.success_data_budget_provided = true;
        c.request.success_data_budget = bytes;
        zcl_command_reply_free(&c.reply);
        zcl_command_reply_init(&c.reply, "zcl.land_stats.v1");
        zcl_native_handle_dev_land_stats(&c.request, &c.reply);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT(!dls_flag(&c.reply.data, "truncated"));
        c.request.success_data_budget--;
        zcl_command_reply_free(&c.reply);
        zcl_command_reply_init(&c.reply, "zcl.land_stats.v1");
        zcl_native_handle_dev_land_stats(&c.request, &c.reply);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_write(&c.reply.data, NULL, 0) <= c.request.success_data_budget);
        ASSERT(dls_flag(&c.reply.data, "truncated"));
        ASSERT(dls_flag(&c.reply.data, "screen_truncated"));
        ASSERT_EQ(dls_int(&c.reply.data, "days_omitted"), 0);
        ASSERT_EQ(dls_int(&c.reply.data, "failures_omitted"), 0);
        ASSERT_EQ(dls_int(dls_sub(&c, "totals"), "landed"), 3);
        ASSERT_EQ(dls_int(dls_sub(&c, "totals"), "failed"), 3);
        ASSERT_EQ(dls_int(dls_sub(&c, "totals"), "busy_s"), 3380);
        ASSERT_EQ(dls_int(dls_sub(&c, "landed_duration"), "median_s"), 700);
        ASSERT_EQ(dls_int(dls_sub(&c, "landed_duration"), "p90_s"), 1000);
        c.request.success_data_budget = 128;
        zcl_command_reply_free(&c.reply);
        zcl_command_reply_init(&c.reply, "zcl.land_stats.v1");
        zcl_native_handle_dev_land_stats(&c.request, &c.reply);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "BUDGET_TOO_SMALL");
        ASSERT_EQ((int)json_size(&c.reply.data), 0);
        c.request.success_data_budget_provided = false;
        zcl_alloc_fault_fail_next("json_push_kv_key");
        zcl_command_reply_free(&c.reply);
        zcl_command_reply_init(&c.reply, "zcl.land_stats.v1");
        zcl_native_handle_dev_land_stats(&c.request, &c.reply);
        ASSERT_EQ((int)c.reply.status, (int)ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "OUT_OF_MEMORY");
        ASSERT_STR_EQ(c.reply.error.phase, "render");
        ASSERT_EQ((int)json_size(&c.reply.data), 0);
        PASS();
    }
_test_next:;
    dls_end(&c);
    failures += dls_totals_case(ledger);
    failures += dls_window_case(ledger);
    failures += dls_read_error_case(dir);
    failures += dls_boundaries_case(dir);
    failures += dls_rows_cap_case(dir);
    failures += dls_cap_case(dir, ledger);
    failures += dls_shared_wait(v2);
    dls_v2_fixture(v2, false);
    failures += dls_v2_happy(v2);
    failures += dls_first_pass(dir);
    failures += dls_v2_registry(v2);
    dls_v2_fixture(v2, true);
    failures += dls_v2_missing(v2);
    failures += dls_v2_unreadable(v2, dir);
    dls_repair_setup(dir, "shared");
    dls_repair_setup(dir, "index");
    failures += dls_binding_order(dir);
    dls_repair_setup(dir, "duplicates");
    dls_repair_setup(dir, "train_retry");
    dls_repair_setup(dir, "mixed");
    dls_repair_setup(dir, "duplicate_tie");
    dls_repair_setup(dir, "tie");
    dls_repair_setup(dir, "repeat");
    dls_repair_setup(dir, "ambiguous");
    failures += dls_repair_shared(dir);
    failures += dls_repair_identity(dir);
    failures += dls_repair_train(dir);
    failures += dls_repair_duplicates(dir);
    failures += dls_repair_train_retry(dir);
    failures += dls_repair_mixed_retry(dir);
    failures += dls_repair_duplicate_tie(dir);
    failures += dls_repair_repeat_member(dir);
    failures += dls_repair_ambiguous_member(dir);
    failures += dls_repair_allocation(dir);
    failures += dls_repair_wait(dir);
    failures += dls_landed_cpu_case(dir);
    failures += dls_physical_cpu_case(dir);
    for (unsigned i = 0; i < 9; ++i) failures += dls_attempt_identity_case(dir, i);
#if !defined(_WIN32)
    for (unsigned i = 0; i < 17; ++i) failures += dls_failed_cpu_case(dir, i);
#endif
    failures += dls_budget_case(dir);
    failures += dls_matrix_case(dir);
    if (failures == 0)
        printf("test_land_stats: all passed\n");
    else
        printf("test_land_stats: %d FAILED\n", failures);
    return failures;
}

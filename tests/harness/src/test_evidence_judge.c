/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ACCEPTANCE BAR for the in-process evidence judges
 * (tools/command/native_soak_judge.c, native_stopwatch_judge.c).
 *
 * Fixture ledgers live in a temp directory and the clock is injected, so each
 * rung of the verdict ladders runs without a node or a host ledger. The cases
 * are the ones the retired judge scripts carried in their --selftest, plus a
 * parity case that runs the soak script on the same ledgers and requires the
 * identical report.
 */

#include "test/test_core.h"

#include "command/native_evidence_judge.h"
#include "command/native_evidence_judge_util.h"

#include "util/spawn.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define EJT_NOW INT64_C(2000000000)
#define EJT_GOOD_TIP 3100000
#define EJT_BELOW_TIP 200
#define EJT_SOAK_BASE INT64_C(1700000000)
#define EJT_SHA_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define EJT_SHA_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static char g_root[512];

static bool ejt_write(const char *path, const char *text, const char *mode)
{
    FILE *f = fopen(path, mode);
    bool ok = f && fputs(text, f) >= 0;
    return f && fclose(f) == 0 && ok;
}

static void ejt_path(char *out, size_t cap, const char *name)
{
    (void)snprintf(out, cap, "%s/%s", g_root, name);
}

/* ── stopwatch ───────────────────────────────────────────────────────── */

static struct zcl_judge_result g_res;

static bool ejt_sw(const char *ledger, const char *slo, const char *expect)
{
    struct zcl_stopwatch_judge_opts o = {
        .history = ledger,
        .max_age_secs = 1000000,
        .expect_sha256 = expect,
        .slo_ledger = slo,
        .checkpoint_height = ZCL_STOPWATCH_CHECKPOINT_HEIGHT,
        .oracle_lag_budget = ZCL_STOPWATCH_ORACLE_LAG_BUDGET,
        .oracle_max_age_secs = ZCL_STOPWATCH_ORACLE_MAX_AGE_SECS,
        .now_unix = EJT_NOW,
    };
    return zcl_stopwatch_judge(&o, &g_res);
}

static bool ejt_is(const char *verdict, int rc)
{
    return strcmp(g_res.verdict, verdict) == 0 && g_res.exit_code == rc;
}

static bool ejt_has(const char *needle)
{
    return strstr(g_res.text, needle) != NULL;
}

static void ejt_row(char *out, size_t cap, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static void ejt_row(char *out, size_t cap, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    (void)vsnprintf(out, cap, fmt, args);
    va_end(args);
}

static int ejt_case_sw_passes(void)
{
    int failures = 0;
    char led[600], row[1024], none[600];
    ejt_path(led, sizeof(led), "sw_pass.jsonl");
    ejt_path(none, sizeof(none), "does-not-exist.jsonl");
    TEST("stopwatch: a modern or legacy pass passes; the SLO ledger may be "
         "missing, stale or within budget") {
        char slo[600];
        ejt_row(row, sizeof(row),
                "{\"ts\":%lld,\"verdict\":\"pass\",\"exit_code\":0,"
                "\"final_network_tip\":%d,\"artifact_dir\":\"/a/1\"}\n",
                (long long)EJT_NOW, EJT_GOOD_TIP);
        ASSERT(ejt_write(led, row, "wb"));
        ASSERT(ejt_sw(led, none, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("qualification=unbound ledger_available=false"));
        ASSERT(ejt_write(led,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"exit_code\":0,"
            "\"artifact_dir\":\"/a/legacy\"}\n", "wb"));
        ASSERT(ejt_sw(led, none, NULL) && ejt_is("PASS", 0));
        ejt_path(slo, sizeof(slo), "slo_close.jsonl");
        ejt_row(row, sizeof(row), "{\"ts\":%lld,\"oracle_height\":%d}\n",
                (long long)EJT_NOW, 3100500);
        ASSERT(ejt_write(slo, row, "wb"));
        ASSERT(ejt_write(led,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":"
            "3100000,\"artifact_dir\":\"/a/1\"}\n", "wb"));
        ASSERT(ejt_sw(led, slo, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("ledger_available=true"));
        ASSERT(ejt_write(slo,
            "{\"meta\":{\"oracle_height\":3100000},\"ts\":2000000000,\"oracle_height\":3200000}\n",
            "wb"));
        ASSERT(ejt_sw(led, slo, NULL) && ejt_is("LAGGING_FIXTURE", 1));
        ASSERT(ejt_write(slo,
            "{\"ts\":2000000000,\"oracle_height\":3100000,\"oracle_\\u0068eight\":3200000}\n",
            "wb"));
        ASSERT(ejt_sw(led, slo, NULL) && ejt_is("INCOMPLETE", 1));
        ejt_path(slo, sizeof(slo), "slo_stale.jsonl");
        ejt_row(row, sizeof(row), "{\"ts\":%lld,\"oracle_height\":%d}\n",
                (long long)(EJT_NOW - 7200), 3200000);
        ASSERT(ejt_write(slo, row, "wb"));
        ASSERT(ejt_sw(led, slo, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("ledger_available=false"));
        PASS();
    } _test_next:;
    return failures;
}

static bool ejt_write_oracle_tail(const char *slo)
{
    FILE *fp = fopen(slo, "wb");
    if (!fp) return false;
    bool ok = fseek(fp, (long)64 * 1024 * 1024 + 1, SEEK_SET) == 0 &&
              fputs("\n{\"ts\":2000000000,\"oracle_height\":3200000}\n", fp) >= 0;
    return fclose(fp) == 0 && ok;
}

static int ejt_case_sw_oracle_tail(void)
{
    int failures = 0;
    char led[600], slo[600];
    ejt_path(led, sizeof led, "sw_large_oracle.jsonl");
    ejt_path(slo, sizeof slo, "slo_large.jsonl");
    TEST("stopwatch: grade a fresh oracle record at the tail of a large ledger") {
        ASSERT(ejt_write(led, "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":3100000}\n", "wb"));
        ASSERT(ejt_write_oracle_tail(slo));
        ASSERT(ejt_sw(led, slo, NULL) && ejt_is("LAGGING_FIXTURE", 1));
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_fixture_gates(void)
{
    int failures = 0;
    char led[600], slo[600], row[1024];
    ejt_path(led, sizeof(led), "sw_gate.jsonl");
    ejt_path(slo, sizeof(slo), "slo_lead.jsonl");
    TEST("stopwatch: a below-checkpoint pass is THIN_FIXTURE, one lagging a "
         "fresh oracle is LAGGING_FIXTURE, and a non-pass is never upgraded") {
        ASSERT(ejt_write(led,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":"
            "200,\"artifact_dir\":\"/a/thin\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("THIN_FIXTURE", 1));
        ejt_row(row, sizeof(row), "{\"ts\":%lld,\"oracle_height\":%d}\n",
                (long long)EJT_NOW, 3200000);
        ASSERT(ejt_write(slo, row, "wb"));
        ASSERT(ejt_write(led,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":"
            "3100000,\"artifact_dir\":\"/a/1\"}\n", "wb"));
        ASSERT(ejt_sw(led, slo, NULL) && ejt_is("LAGGING_FIXTURE", 1));
        ASSERT(ejt_has("lags_oracle_3200000_by_100000_gt_budget_2000"));
        ASSERT(ejt_write(led,
            "{\"ts\":2000000000,\"verdict\":\"seam\",\"exit_code\":3,"
            "\"final_network_tip\":200,\"artifact_dir\":\"/a/seam\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("FAIL", 1));
        ASSERT(ejt_write(led,
            "{\"ts\":2000000000,\"verdict\":\"readback-failed\",\"exit_code\":6,"
            "\"final_network_tip\":-1,\"artifact_dir\":\"/a/rb\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("FAIL", 1));
        ASSERT(ejt_has("last_run_verdict_readback-failed_age_0s class=unrecorded"));
        ASSERT(strcmp(g_res.artifact, "/a/rb") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_history_fields(void)
{
    int failures = 0;
    char led[600], art[600], proof[700], row[1400];
    ejt_path(led, sizeof led, "sw_fields.jsonl");
    ejt_path(art, sizeof art, "sw_fields_art");
    (void)snprintf(proof, sizeof proof, "%s/proof.json", art);
    TEST("stopwatch: bound history fields retain their root identity and JSON types") {
        ASSERT(mkdir(art, 0700) == 0);
        ASSERT(ejt_write(proof, "{\"verdict\":\"pass\"}\n", "wb"));
        ejt_row(row, sizeof(row),
                "{\"ts\":2000000000,\"meta\":{\"verdict\":\"pass\"},\"verdict\":\"fail\","
                "\"exit_code\":7,\"node_bin_sha256\":\"%s\",\"artifact_dir\":\"%s\"}\n",
                EJT_SHA_A, art);
        ASSERT(ejt_write(led, row, "wb"));
        ASSERT(ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("FAIL", 1));
        ejt_row(row, sizeof(row),
                "{\"ts\":2000000000,\"verdict\":\"pass\",\"ver\\u0064ict\":\"fail\","
                "\"node_bin_sha256\":\"%s\",\"artifact_dir\":\"%s\"}\n", EJT_SHA_A, art);
        ASSERT(ejt_write(led, row, "wb"));
        ASSERT(ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("STALE", 2));
        static const char *const bad_tips[] = {"\"1\"", "true", "[]", "{}", "1.0", "1e0"};
        for (size_t i = 0; i < sizeof bad_tips / sizeof bad_tips[0]; i++) {
            ejt_row(row, sizeof(row),
                    "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":%s,"
                    "\"node_bin_sha256\":\"%s\",\"artifact_dir\":\"%s\"}\n", bad_tips[i], EJT_SHA_A, art);
            ASSERT(ejt_write(led, row, "wb") && ejt_sw(led, NULL, EJT_SHA_A));
            ASSERT(ejt_is("INCOMPLETE", 1));
        }
        ejt_row(row, sizeof(row),
                "{\"ts\":2000000000,\"verdict\":\"pass\",\"note\":\"\xff\","
                "\"node_bin_sha256\":\"%s\",\"artifact_dir\":\"%s\"}\n", EJT_SHA_A, art);
        ASSERT(ejt_write(led, row, "wb") && ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("STALE", 2));
        ejt_row(row, sizeof(row),
                "{\"ts\":2000000000,\"verdict\":\"pass\",\"note\":\"\xc3\xa9\",\"final_network_tip\":null,"
                "\"node_bin_sha256\":\"%s\",\"artifact_dir\":\"%s\"}\n", EJT_SHA_A, art);
        ASSERT(ejt_write(led, row, "wb") && ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("PASS", 0));
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_qualify(void)
{
    int failures = 0;
    char led[600], art[600], proof[700], row[1400], gone[600];
    ejt_path(led, sizeof(led), "sw_q.jsonl");
    ejt_path(art, sizeof(art), "q_art");
    ejt_path(gone, sizeof(gone), "q_missing");
    (void)snprintf(proof, sizeof(proof), "%s/proof.json", art);
    TEST("stopwatch: qualification binds a pass to the executable it measured "
         "and to an artifact whose own proof says pass") {
        ASSERT(mkdir(art, 0700) == 0 || access(art, F_OK) == 0);
        ASSERT(ejt_write(proof, "{\"verdict\": \"pass\"}\n", "wb"));
        ejt_row(row, sizeof(row),
                "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":"
                "3100000,\"node_bin_sha256\":\"%s\",\"artifact_dir\":\"%s\"}\n",
                EJT_SHA_A, art);
        ASSERT(ejt_write(led, row, "wb"));
        ASSERT(ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("PASS", 0));
        ASSERT(ejt_has("qualification=bound executable="));
        ASSERT(ejt_sw(led, NULL, EJT_SHA_B) && ejt_is("WRONG_ARTIFACT", 1));
        ASSERT(ejt_write(led,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"artifact_dir\":\"/a/l\"}\n",
            "wb"));
        ASSERT(ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("UNBOUND", 1));
        ejt_row(row, sizeof(row),
                "{\"ts\":2000000000,\"verdict\":\"pass\",\"node_bin_sha256\":"
                "\"%s\",\"artifact_dir\":\"%s\"}\n", EJT_SHA_A, gone);
        ASSERT(ejt_write(led, row, "wb"));
        ASSERT(ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("INCOMPLETE", 1));
        ASSERT(ejt_write(proof, "{\"verdict\": \"stalled-named\"}\n", "wb"));
        ejt_row(row, sizeof(row),
                "{\"ts\":2000000000,\"verdict\":\"pass\",\"node_bin_sha256\":"
                "\"%s\",\"artifact_dir\":\"%s\"}\n", EJT_SHA_A, art);
        ASSERT(ejt_write(led, row, "wb"));
        ASSERT(ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("INCOMPLETE", 1));
        ejt_row(row, sizeof(row),
                "{\"ts\":%lld,\"verdict\":\"pass\",\"node_bin_sha256\":"
                "\"%s\",\"artifact_dir\":\"%s\"}\n",
                (long long)(EJT_NOW - 2000000), EJT_SHA_A, art);
        ASSERT(ejt_write(led, row, "wb"));
        ASSERT(ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("STALE", 2));
        PASS();
    } _test_next:;
    return failures;
}

/* Judge relative paths only while inside the isolated fixture directory. */
static bool ejt_sw_relative_artifact(const char *dir, const char *body, const char *verdict, int rc)
{
    char saved[4096];
    if (!getcwd(saved, sizeof saved) || chdir(dir) != 0) return false;
    bool ok = ejt_write("history.jsonl", body, "wb") &&
              ejt_sw("history.jsonl", NULL, EJT_SHA_A) && ejt_is(verdict, rc);
    return chdir(saved) == 0 && ok;
}

static int ejt_case_sw_missing_artifact(void)
{
    int failures = 0;
    char dir[600], dash[700], proof[750];
    ejt_path(dir, sizeof dir, "sw_relative");
    (void)snprintf(dash, sizeof dash, "%s/-", dir);
    (void)snprintf(proof, sizeof proof, "%s/proof.json", dash);
    TEST("stopwatch: bound proof lookup requires a recorded artifact directory") {
        ASSERT(mkdir(dir, 0700) == 0);
        ASSERT(mkdir(dash, 0700) == 0);
        ASSERT(ejt_write(proof, "{\"verdict\":\"pass\"}\n", "wb"));
        ASSERT(ejt_sw_relative_artifact(dir,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"node_bin_sha256\":\"" EJT_SHA_A "\"}\n",
            "INCOMPLETE", 1));
        ASSERT(ejt_sw_relative_artifact(dir,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"node_bin_sha256\":\"" EJT_SHA_A
            "\",\"artifact_dir\":\"-\"}\n", "PASS", 0));
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_sw_proof_rejected(const char *label, const char *body)
{
    int failures = 0;
    char led[600], art[600], proof[700], row[1400];
    ejt_path(led, sizeof(led), "sw_proof_shape.jsonl");
    ejt_path(art, sizeof(art), "proof_shape_art");
    (void)snprintf(proof, sizeof(proof), "%s/proof.json", art);
    TEST(label) {
        ASSERT(mkdir(art, 0700) == 0 || access(art, F_OK) == 0);
        ejt_row(row, sizeof(row),
                "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":"
                "3100000,\"node_bin_sha256\":\"%s\",\"artifact_dir\":\"%s\"}\n",
                EJT_SHA_A, art);
        ASSERT(ejt_write(led, row, "wb"));
        ASSERT(ejt_write(proof, "{\"verdict\":\"pass\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("PASS", 0));
        /* Only proof bytes change: the ledger, clock, tip and pin remain bound. */
        ASSERT(ejt_write(proof, body, "wb"));
        ASSERT(ejt_sw(led, NULL, EJT_SHA_A) && ejt_is("INCOMPLETE", 1));
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_proof_shapes(void)
{
    static const struct { const char *label; const char *body; } cases[] = {
        {"stopwatch: root FAIL cannot borrow a nested PASS",
         "{\"verdict\":\"fail\",\"nested\":{\"verdict\":\"pass\"}}\n"},
        {"stopwatch: malformed proof with a PASS token is incomplete",
         "{\"verdict\":\"pass\",broken}\n"},
        {"stopwatch: physically invalid UTF-8 cannot qualify a proof",
         "{\"verdict\":\"pass\",\"detail\":\"\xff\"}\n"},
        {"stopwatch: truncated proof with a PASS token is incomplete",
         "{\"verdict\":\"pass\","},
        {"stopwatch: duplicate PASS then FAIL verdict is incomplete",
         "{\"verdict\":\"pass\",\"verdict\":\"fail\"}\n"},
        {"stopwatch: duplicate FAIL then PASS verdict is incomplete",
         "{\"verdict\":\"fail\",\"verdict\":\"pass\"}\n"},
        {"stopwatch: array-root PASS is not a proof verdict",
         "[{\"verdict\":\"pass\"}]\n"},
        {"stopwatch: nested-only PASS is not a root verdict",
         "{\"nested\":{\"verdict\":\"pass\"}}\n"},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        failures += ejt_sw_proof_rejected(cases[i].label, cases[i].body);
    return failures;
}

static int ejt_case_sw_stale(void)
{
    int failures = 0;
    char led[600];
    ejt_path(led, sizeof(led), "sw_stale.jsonl");
    TEST("stopwatch: a missing, empty or ts-less ledger and a row past the "
         "window are STALE with the cause named") {
        ASSERT(ejt_sw("/nonexistent/ledger.jsonl", NULL, NULL));
        ASSERT(ejt_is("STALE", 2) && strcmp(g_res.reason, "no_evidence_file") == 0);
        ASSERT(ejt_write(led, "{\"ts\":2000000000,\"verdict\":\"pass\"}\n\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ASSERT(strcmp(g_res.reason, "empty_last_line") == 0);
        ASSERT(ejt_write(led, "{\"verdict\":\"pass\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ASSERT(strcmp(g_res.reason, "malformed_last_line_no_ts") == 0);
        ASSERT(ejt_write(led, "{\"ts\":2000000000}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ASSERT(strcmp(g_res.reason, "missing_verdict_field") == 0);
        ASSERT(ejt_write(led, "{\"ts\":1000000000,\"verdict\":\"pass\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ASSERT(strcmp(g_res.reason,
                      "last_sample_age_1000000000s_gt_1000000s") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static void ejt_skip_row(char *out, size_t cap, long long ts, const char *why,
                         const char *art)
{
    ejt_row(out, cap,
            "{\"ts\":%lld,\"verdict\":\"skip\",\"exit_code\":2,"
            "\"artifact_dir\":\"%s\",\"skip_reason\":\"%s\"}\n",
            ts, art, why);
}

static int ejt_case_sw_streaks(void)
{
    int failures = 0;
    char led[600], a[400], b[400];
    static const char dead[] = "serving peer not reachable: 127.0.0.1:39070";
    ejt_path(led, sizeof(led), "sw_streak.jsonl");
    TEST("stopwatch: the skip streak is reported, alarms only at its class "
         "threshold, and never moves the verdict") {
        ejt_skip_row(a, sizeof(a), EJT_NOW, dead, "/a/1");
        ASSERT(ejt_write(led, a, "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("FAIL", 1));
        ASSERT(ejt_has("SKIP_STREAK skip_streak=1") && !g_res.alarm[0]);
        ejt_skip_row(a, sizeof(a), EJT_NOW - 21600, dead, "/a/1");
        ejt_skip_row(b, sizeof(b), EJT_NOW, dead, "/a/2");
        ASSERT(ejt_write(led, a, "wb") && ejt_write(led, b, "ab"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("FAIL", 1));
        ASSERT(strstr(g_res.alarm, "ALARM class=fixture_absent skip_streak=2"));
        ASSERT(!strstr(g_res.alarm, "VERDICT"));
        ejt_skip_row(a, sizeof(a), EJT_NOW - 43200, dead, "/a/1");
        ejt_skip_row(b, sizeof(b), EJT_NOW - 21600, dead, "/a/2");
        ASSERT(ejt_write(led, a, "wb") && ejt_write(led, b, "ab"));
        ASSERT(ejt_write(led,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"exit_code\":0,"
            "\"final_network_tip\":3100000,\"artifact_dir\":\"/a/p\"}\n", "ab"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("SKIP_STREAK skip_streak=0") && !g_res.alarm[0]);
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_skip_classes(void)
{
    int failures = 0;
    char led[600], a[400];
    ejt_path(led, sizeof(led), "sw_class.jsonl");
    TEST("stopwatch: benign skips never alarm, a config error alarms on the "
         "first, a legacy row is unclassified") {
        ASSERT(ejt_write(led, "", "wb"));
        for (int i = 0; i < 5; i++) {
            ejt_skip_row(a, sizeof(a), EJT_NOW,
                         "no valid --client-rpc / ZCL_ND_CLIENT_RPCPORT given",
                         "/a/b");
            ASSERT(ejt_write(led, a, "ab"));
        }
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("FAIL", 1));
        ASSERT(ejt_has("class=not_configured threshold=0") && !g_res.alarm[0]);
        ejt_skip_row(a, sizeof(a), EJT_NOW,
                     "node binary absent/not executable: /nope/zclassic23",
                     "/a/c");
        ASSERT(ejt_write(led, a, "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("FAIL", 1));
        ASSERT(strstr(g_res.alarm, "ALARM class=config_error skip_streak=1"));
        ASSERT(ejt_write(led,
            "{\"ts\":2000000000,\"verdict\":\"skip\",\"exit_code\":2,"
            "\"artifact_dir\":\"/a/l\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("FAIL", 1));
        ASSERT(ejt_has("class=unclassified threshold=2") && !g_res.alarm[0]);
        PASS();
    } _test_next:;
    return failures;
}

/* ── soak ────────────────────────────────────────────────────────────── */

static bool ejt_soak_line(FILE *f, int64_t ts, int gap, int nr, int64_t aet,
                          int rss, const char *sha)
{
    return fprintf(f,
        "{\"ts\":%lld,\"soak_height\":%lld,\"zd_height\":%lld,\"gap\":%d,"
        "\"nrestarts\":%d,\"active_enter_ts\":%lld,\"rss_kb\":%d,"
        "\"binary_sha256\":\"%s\",\"security_review_required\":false,"
        "\"security_posture_ok\":true,\"window_eligible\":true,\"ok\":true}\n",
        (long long)ts, (long long)(3000000 + ts % 100000),
        (long long)(3000000 + ts % 100000 + gap), gap, nr, (long long)aet, rss,
        sha) > 0;
}

static bool ejt_soak_judge(const char *dir, int64_t hours, int64_t now,
                           bool allow_stale)
{
    char file[700];
    struct zcl_soak_judge_opts o = {.window_hours = hours, .allow_stale = allow_stale,
                                    .now_unix = now};
    (void)snprintf(file, sizeof(file), "%s/evidence.jsonl", dir);
    o.file = file;
    return zcl_soak_judge(&o, &g_res);
}

/* Writes `count` hourly samples from `base`, calling `edit` for each index to
 * let a case override the sample; the default is a healthy one. */
typedef bool (*ejt_edit)(FILE *f, int i, int64_t ts);

static bool ejt_healthy(FILE *f, int i, int64_t ts)
{
    (void)i;
    return ejt_soak_line(f, ts, 0, 1, EJT_SOAK_BASE - 500, 1500000, EJT_SHA_A);
}

static bool ejt_soak_ledger(const char *dir, int count, ejt_edit edit)
{
    char file[700];
    FILE *f;
    bool ok;
    (void)mkdir(dir, 0700);
    (void)snprintf(file, sizeof(file), "%s/evidence.jsonl", dir);
    f = fopen(file, "wb");
    ok = f != NULL;
    for (int i = 0; ok && i < count; i++)
        ok = edit(f, i, EJT_SOAK_BASE + (int64_t)i * 3600);
    return f && fclose(f) == 0 && ok;
}

static bool ejt_restart_field_missing(FILE *f, int i, int64_t ts, bool missing_counter)
{
    if (i != 80) return ejt_healthy(f, i, ts);
    return fprintf(f,
        "{\"ts\":%lld,\"soak_height\":100,\"zd_height\":100,\"gap\":0,"
        "\"nrestarts\":%s,\"active_enter_ts\":%s,\"rss_kb\":1500000,"
        "\"binary_sha256\":\"%s\",\"security_review_required\":false,"
        "\"security_posture_ok\":true,\"window_eligible\":true,\"ok\":true}\n",
        (long long)ts, missing_counter ? "null" : "1",
        missing_counter ? "1699999500" : "null", EJT_SHA_A) > 0;
}

static bool ejt_missing_restart_count(FILE *f, int i, int64_t ts)
{
    return ejt_restart_field_missing(f, i, ts, true);
}

static bool ejt_missing_active_time(FILE *f, int i, int64_t ts)
{
    return ejt_restart_field_missing(f, i, ts, false);
}

static bool ejt_future_active_time(FILE *f, int i, int64_t ts)
{
    if (i != 80) return ejt_healthy(f, i, ts);
    return ejt_soak_line(f, ts, 0, 1, INT64_MAX, 1500000, EJT_SHA_A);
}

static bool ejt_boundary_active_time(FILE *f, int i, int64_t ts)
{
    (void)i;
    return ejt_soak_line(f, ts, 0, 1, EJT_SOAK_BASE, 1500000, EJT_SHA_A);
}

static bool ejt_missing_outside_window(FILE *f, int i, int64_t ts)
{
    return i == 0 ? ejt_restart_field_missing(f, 80, ts, true) : ejt_healthy(f, i, ts);
}

static bool ejt_hole(FILE *f, int i, int64_t ts)
{
    return (i >= 50 && i <= 53) || ejt_healthy(f, i, ts);
}

static bool ejt_gap(FILE *f, int i, int64_t ts)
{
    int gap = (i >= 60 && i <= 69) ? 1 : 0;
    return ejt_soak_line(f, ts, gap, 1, EJT_SOAK_BASE - 500, 1500000, EJT_SHA_A);
}

static bool ejt_operator(FILE *f, int i, int64_t ts)
{
    return i < 100 ? ejt_soak_line(f, ts, 0, 2, EJT_SOAK_BASE - 500, 1500000, EJT_SHA_A)
                   : ejt_soak_line(f, ts, 0, 0, EJT_SOAK_BASE + 100 * 3600 - 30,
                                   1500000, EJT_SHA_A);
}

static bool ejt_recycle(FILE *f, int i, int64_t ts)
{
    return i < 80 ? ejt_soak_line(f, ts, 0, 1, EJT_SOAK_BASE - 500, 1500000, EJT_SHA_A)
                  : ejt_soak_line(f, ts, 0, 2, EJT_SOAK_BASE + 80 * 3600 - 100,
                                  1500000, EJT_SHA_A);
}

static bool ejt_ambiguous(FILE *f, int i, int64_t ts)
{
    return i < 100 ? ejt_soak_line(f, ts, 0, 5, EJT_SOAK_BASE - 500, 1500000, EJT_SHA_A)
                   : ejt_soak_line(f, ts, 0, 7, EJT_SOAK_BASE + 100 * 3600 - 30,
                                   1500000, EJT_SHA_A);
}

static bool ejt_swap(FILE *f, int i, int64_t ts)
{
    return ejt_soak_line(f, ts, 0, 1, EJT_SOAK_BASE - 500, 1500000,
                         i == 100 ? EJT_SHA_B : EJT_SHA_A);
}

static bool ejt_soak_down(FILE *f, int i, int64_t ts)
{
    if (i == 0 || i == 56 || i == 112 || i == 168)
        return ejt_healthy(f, i, ts);
    return fprintf(f,
        "{\"ts\":%lld,\"soak_height\":null,\"zd_height\":%lld,\"gap\":null,"
        "\"nrestarts\":1,\"active_enter_ts\":%lld,\"rss_kb\":null,"
        "\"mainpid\":null,\"ok\":false}\n",
        (long long)ts, (long long)(3000000 + ts % 100000),
        (long long)(EJT_SOAK_BASE - 500)) > 0;
}

static bool ejt_oracle_thin(FILE *f, int i, int64_t ts)
{
    if (i < 20 || i > 49)
        return ejt_healthy(f, i, ts);
    return fprintf(f,
        "{\"ts\":%lld,\"soak_height\":%lld,\"zd_height\":null,\"gap\":null,"
        "\"nrestarts\":1,\"active_enter_ts\":%lld,\"rss_kb\":1500000,"
        "\"mainpid\":777,\"ok\":false}\n",
        (long long)ts, (long long)(3000000 + ts % 100000),
        (long long)(EJT_SOAK_BASE - 500)) > 0;
}

static bool ejt_posture(FILE *f, int i, int64_t ts, const char *posture)
{
    if (i != 80)
        return ejt_healthy(f, i, ts);
    return fprintf(f,
        "{\"ts\":%lld,\"soak_height\":3000000,\"zd_height\":3000000,\"gap\":0,"
        "\"nrestarts\":1,\"active_enter_ts\":%lld,\"rss_kb\":1500000,%s"
        "\"ok\":true}\n",
        (long long)ts, (long long)(EJT_SOAK_BASE - 500), posture) > 0;
}

static bool ejt_review(FILE *f, int i, int64_t ts)
{
    return ejt_posture(f, i, ts,
        "\"security_review_required\":true,\"security_posture_ok\":false,"
        "\"window_eligible\":false,");
}

static bool ejt_unknown(FILE *f, int i, int64_t ts)
{
    return ejt_posture(f, i, ts, "");
}

static bool ejt_sec_gap(FILE *f, int i, int64_t ts)
{
    return ejt_posture(f, i, ts,
        "\"security_review_required\":false,\"security_posture_ok\":false,"
        "\"window_eligible\":false,");
}

static bool ejt_legacy(FILE *f, int i, int64_t ts)
{
    (void)i;
    return fprintf(f,
        "{\"ts\":%lld,\"soak_height\":3000000,\"zd_height\":3000000,\"gap\":0,"
        "\"nrestarts\":0,\"active_enter_ts\":%lld,\"rss_kb\":1500000,"
        "\"mainpid\":4242,\"security_review_required\":false,"
        "\"security_posture_ok\":true,\"window_eligible\":true,\"ok\":true}\n",
        (long long)ts, (long long)(EJT_SOAK_BASE - 500)) > 0;
}

#define EJT_FRESH (EJT_SOAK_BASE + 168 * 3600 + 60)

static bool ejt_soak_case(const char *name, int count, ejt_edit edit,
                          int64_t now, const char *verdict, const char *reason,
                          int rc)
{
    char dir[600];
    ejt_path(dir, sizeof(dir), name);
    return ejt_soak_ledger(dir, count, edit) &&
           ejt_soak_judge(dir, 168, now, false) && ejt_is(verdict, rc) &&
           strstr(g_res.reason, reason) != NULL;
}

static int ejt_case_soak_verdicts(void)
{
    int failures = 0;
    TEST("soak: a covered clean week is MET with one autonomous recycle "
         "reported; the ladder refuses every defect with its named reason") {
        ASSERT(ejt_soak_case("sk_green", 169, ejt_recycle, EJT_FRESH, "MET", "", 0));
        ASSERT(ejt_has("restarts_in_window=1 ambiguous_restarts=1 operator_interventions=0"));
        ASSERT(ejt_soak_case("sk_nr_missing", 169, ejt_missing_restart_count, EJT_FRESH,
                             "INSUFFICIENT", "restart_evidence_unknown_in_1_of_169_samples", 2));
        ASSERT(ejt_soak_case("sk_aet_missing", 169, ejt_missing_active_time, EJT_FRESH,
                             "INSUFFICIENT", "restart_evidence_unknown_in_1_of_169_samples", 2));
        ASSERT(ejt_soak_case("sk_future_aet", 169, ejt_future_active_time, EJT_FRESH,
                             "INSUFFICIENT", "restart_evidence_unknown_in_1_of_169_samples", 2));
        ASSERT(ejt_soak_case("sk_boundary_aet", 169, ejt_boundary_active_time, EJT_FRESH, "MET", "", 0));
        ASSERT(ejt_soak_case("sk_outside", 170, ejt_missing_outside_window, EJT_FRESH + 3600, "MET", "", 0));
        ASSERT(ejt_soak_case("sk_short", 12, ejt_healthy,
                             EJT_SOAK_BASE + 11 * 3600 + 60, "INSUFFICIENT",
                             "window_short_", 2));
        ASSERT(ejt_has("window_covered_hours=11.000"));
        ASSERT(ejt_soak_case("sk_hole", 169, ejt_hole, EJT_FRESH, "NOT_MET",
                             "sampling_hole_", 1));
        ASSERT(ejt_soak_case("sk_gap", 169, ejt_gap, EJT_FRESH, "NOT_MET",
                             "gap_nonzero_in_10_of_169_ok_samples", 1));
        ASSERT(ejt_soak_case("sk_op", 169, ejt_operator, EJT_FRESH, "NOT_MET",
                             "operator_intervention_detected", 1));
        ASSERT(ejt_soak_case("sk_down", 169, ejt_soak_down, EJT_FRESH, "NOT_MET",
                             "soak_unreachable_in_165_of_169_samples", 1));
        ASSERT(ejt_soak_case("sk_thin", 169, ejt_oracle_thin, EJT_FRESH,
                             "INSUFFICIENT", "oracle_coverage_thin_ok_139_of_169", 2));
        ASSERT(ejt_soak_case("sk_amb", 169, ejt_ambiguous, EJT_FRESH, "MET", "", 0));
        ASSERT(ejt_has("restarts_in_window=2 ambiguous_restarts=2 operator_interventions=0"));
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_soak_identity_posture(void)
{
    int failures = 0;
    TEST("soak: a posture or binary-identity gap can never earn MET") {
        ASSERT(ejt_soak_case("sk_rev", 169, ejt_review, EJT_FRESH, "NOT_MET",
                             "security_review_required_in_1_of_169_samples", 1));
        ASSERT(ejt_soak_case("sk_unk", 169, ejt_unknown, EJT_FRESH, "INSUFFICIENT",
                             "security_posture_unknown_in_1_of_169_samples", 2));
        ASSERT(ejt_soak_case("sk_sgap", 169, ejt_sec_gap, EJT_FRESH, "NOT_MET",
                             "security_posture_gap_in_1_of_169_samples", 1));
        ASSERT(ejt_soak_case("sk_swap", 169, ejt_swap, EJT_FRESH, "NOT_MET",
                             "binary_identity_changed", 1));
        ASSERT(ejt_soak_case("sk_leg", 169, ejt_legacy, EJT_FRESH, "INSUFFICIENT",
                             "binary_identity_unknown_in_169_of_169_samples", 2));
        PASS();
    } _test_next:;
    return failures;
}

#define EJT_SOAK_PARITY "\"zd_height\":3000000,\"gap\":0,"
#define EJT_SOAK_BIN "\"binary_sha256\":\"" EJT_SHA_A "\","
#define EJT_SOAK_SEC "\"security_review_required\":false,\"security_posture_ok\":true,"
#define EJT_SOAK_SRC "\"source_root_sha3\":\"" EJT_SHA_A "\","

static bool ejt_height_pair(FILE *f, int64_t ts, int64_t height)
{
    return fprintf(f,
        "{\"ts\":%lld,\"soak_height\":%lld,\"zd_height\":%lld,\"gap\":0,"
        "\"nrestarts\":1,\"active_enter_ts\":1699999500,"
        EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC "\"ok\":true}\n",
        (long long)ts, (long long)height, (long long)height) > 0;
}

static bool ejt_height_bounds(FILE *f, int i, int64_t ts)
{
    return ejt_height_pair(f, ts, i ? INT32_MAX : 0);
}

static bool ejt_impossible_heights(FILE *f, int i, int64_t ts)
{
    if (i == 80) return ejt_height_pair(f, ts, -1);
    if (i == 81) return ejt_height_pair(f, ts, (int64_t)INT32_MAX + 1);
    return ejt_height_bounds(f, i, ts);
}

static int ejt_case_height_bounds(void)
{
    int failures = 0;
    TEST("soak: equal impossible heights cannot supply tip agreement") {
        ASSERT(ejt_soak_case("sk_height_bounds", 169, ejt_height_bounds, EJT_FRESH,
                             "MET", "gap0_100.00pct", 0));
        ASSERT(ejt_soak_case("sk_invalid_pair", 169, ejt_impossible_heights, EJT_FRESH,
                             "INSUFFICIENT", "invalid_height_pair_in_2_of_169_samples", 2));
        ASSERT(ejt_has("window_eligible_samples=167/169"));
        ASSERT(ejt_has("ok_samples=167/169"));
        PASS();
    } _test_next:;
    return failures;
}

static bool ejt_adversarial_ledger(const char *dir, const char *middle)
{
    const char healthy[] = EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC "\"ok\":true";
    char file[700];
    (void)mkdir(dir, 0700);
    (void)snprintf(file, sizeof(file), "%s/evidence.jsonl", dir);
    FILE *f = fopen(file, "wb");
    bool ok = f != NULL;
    for (int i = 0; ok && i <= 168; i++) {
        int64_t ts = EJT_SOAK_BASE + (int64_t)i * 3600;
        ok = fprintf(f, "{\"ts\":%lld,\"soak_height\":3000000,"
                        "\"nrestarts\":1,\"active_enter_ts\":1699999500,%s}\n",
                     (long long)ts, i == 80 ? middle : healthy) > 0;
    }
    return f && fclose(f) == 0 && ok;
}

static int ejt_case_soak_fail_closed(void)
{
    static const struct {
        const char *name, *middle, *verdict, *reason;
        int rc;
    } cases[] = {
        {"sk_missing_oracle", "\"gap\":0," EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC "\"ok\":true",
         "INSUFFICIENT", "invalid_height_pair_in_1_of_169_samples", 2},
        {"sk_lag", "\"zd_height\":3000002,\"gap\":2," EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC "\"ok\":true",
         "NOT_MET", "absolute_gap_gt_1_in_1_of_169_samples", 1},
        {"sk_ahead", "\"zd_height\":2999998,\"gap\":-2," EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC "\"ok\":false",
         "NOT_MET", "absolute_gap_gt_1_in_1_of_169_samples", 1},
        {"sk_false_gap", "\"zd_height\":2999998,\"gap\":0," EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC "\"ok\":true",
         "NOT_MET", "absolute_gap_gt_1_in_1_of_169_samples", 1},
        {"sk_gap_min", "\"zd_height\":3000000,\"gap\":-9223372036854775808,"
         EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC "\"ok\":true",
         "NOT_MET", "absolute_gap_gt_1_in_1_of_169_samples", 1},
        {"sk_hash", EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC
         "\"soak_hash\":\"" EJT_SHA_A "\",\"zd_hash\":\"" EJT_SHA_B "\",\"ok\":true",
         "NOT_MET", "equal_height_hash_mismatch_in_1_of_169_samples", 1},
        {"sk_partial_hash", EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC
         "\"soak_hash\":\"" EJT_SHA_A "\",\"ok\":true",
         "INSUFFICIENT", "block_hash_evidence_incomplete_in_1_of_169_samples", 2},
        {"sk_partial_hash_unequal", "\"zd_height\":2999999,\"gap\":0,"
         EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC "\"soak_hash\":\"" EJT_SHA_A "\",\"ok\":true",
         "INSUFFICIENT", "block_hash_evidence_incomplete_in_1_of_169_samples", 2},
        {"sk_false_zero_gap", "\"zd_height\":2999999,\"gap\":0,"
         EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC "\"ok\":true",
         "MET", "covered_168.0h_hole_max_3600s_gap0_99.41pct", 0},
        {"sk_matching_hash", EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC
         "\"soak_hash\":\"" EJT_SHA_A "\",\"zd_hash\":\"" EJT_SHA_A "\",\"ok\":true",
         "MET", "covered_168.0h_hole_max_3600s_gap0_100.00pct", 0},
        {"sk_one_ahead", "\"zd_height\":2999999,\"gap\":-1," EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC
         "\"soak_hash\":\"" EJT_SHA_A "\",\"zd_hash\":\"" EJT_SHA_B "\",\"ok\":true",
         "MET", "covered_168.0h_hole_max_3600s_gap0_99.41pct", 0},
        {"sk_source", EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SEC
         "\"source_root_sha3\":\"" EJT_SHA_B "\",\"ok\":true",
         "NOT_MET", "source_identity_changed_in_1_of_169_identity_samples", 1},
        {"sk_source_missing", EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SEC "\"ok\":true",
         "INSUFFICIENT", "source_identity_unknown_in_1_of_169_samples", 2},
        {"sk_binary", EJT_SOAK_PARITY EJT_SOAK_SEC EJT_SOAK_SRC
         "\"binary_sha256\":\"" EJT_SHA_B "\",\"ok\":true",
         "NOT_MET", "binary_identity_changed_in_1_of_169_identity_samples", 1},
        {"sk_review_missing", EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SRC
         "\"security_posture_ok\":true,\"ok\":true",
         "INSUFFICIENT", "security_posture_unknown_in_1_of_169_samples", 2},
        {"sk_posture_missing", EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SRC
         "\"security_review_required\":false,\"ok\":true",
         "INSUFFICIENT", "security_posture_unknown_in_1_of_169_samples", 2},
        {"sk_nested_posture", EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SRC
         "\"nested\":{" EJT_SOAK_SEC "\"ok\":true},\"ok\":true",
         "INSUFFICIENT", "security_posture_unknown_in_1_of_169_samples", 2},
        {"sk_incomplete_posture", EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC
         "\"verdict_complete\":false,\"ok\":true",
         "INSUFFICIENT", "security_posture_unknown_in_1_of_169_samples", 2},
        {"sk_duplicate_posture", EJT_SOAK_PARITY EJT_SOAK_BIN EJT_SOAK_SEC EJT_SOAK_SRC
         "\"security_posture_ok\":false,\"ok\":true",
         "INSUFFICIENT", "security_posture_unknown_in_1_of_169_samples", 2},
    };
    int failures = 0;
    TEST("soak: a single adversarial sample refuses an otherwise healthy window") {
        bool all = true;
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char dir[600], verdict_line[ZCL_JUDGE_REASON_MAX + 64];
            ejt_path(dir, sizeof(dir), cases[i].name);
            ASSERT(ejt_adversarial_ledger(dir, cases[i].middle));
            ASSERT(ejt_soak_judge(dir, 168, EJT_FRESH, false));
            (void)snprintf(verdict_line, sizeof(verdict_line),
                           "soak-evidence: VERDICT=%s reason=%s\n",
                           cases[i].verdict, cases[i].reason);
            if (!ejt_is(cases[i].verdict, cases[i].rc) ||
                strcmp(g_res.reason, cases[i].reason) != 0 || !ejt_has(verdict_line)) {
                printf("%s: expected %s reason=%s, got %s reason=%s\n",
                       cases[i].name, cases[i].verdict, cases[i].reason,
                       g_res.verdict, g_res.reason);
                all = false;
            } else {
                printf("%s %s", cases[i].name, verdict_line);
            }
        }
        ASSERT(all);
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_soak_window_edges(void)
{
    int failures = 0;
    char dir[600];
    ejt_path(dir, sizeof(dir), "sk_edge");
    TEST("soak: the start slack covers timer jitter, a stale tail caps at "
         "INSUFFICIENT and allow_stale judges history") {
        ASSERT(ejt_soak_ledger(dir, 169, ejt_healthy));
        ASSERT(ejt_soak_judge(dir, 168, EJT_SOAK_BASE - 1, true));
        ASSERT(ejt_is("INSUFFICIENT", 2) && ejt_has("ignored_future_samples=169"));
        ASSERT(ejt_soak_judge(dir, 168, EJT_SOAK_BASE + 167 * 3600, false));
        ASSERT(ejt_is("INSUFFICIENT", 2) && ejt_has("ignored_future_samples=1"));
        ASSERT(ejt_soak_judge(dir, 168, EJT_SOAK_BASE + 168 * 3600, false));
        ASSERT(ejt_is("MET", 0) && g_res.newest_age_sec == 0);
        ASSERT(ejt_soak_judge(dir, 168, EJT_FRESH + 2592000, false));
        ASSERT(ejt_is("INSUFFICIENT", 2) &&
               strstr(g_res.reason, "stale_evidence_age_2592060s") != NULL);
        ASSERT(g_res.newest_age_sec > 168 * 3600);
        ASSERT(ejt_soak_judge(dir, 168, EJT_FRESH + 2592000, true));
        ASSERT(ejt_is("MET", 0));
        ASSERT(ejt_soak_judge("/nonexistent/soak", 168, EJT_FRESH, false));
        ASSERT(ejt_is("INSUFFICIENT", 2) &&
               strcmp(g_res.reason, "no_evidence_file") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static bool ejt_soak_min_ts(FILE *f, int i, int64_t ts)
{
    return ejt_healthy(f, i, INT64_MIN + ts - EJT_SOAK_BASE);
}

static bool ejt_soak_embedded_nul(FILE *f, int i, int64_t ts)
{
    if (i == 169)
        return fputc(0, f) == 0 && ejt_healthy(f, i, ts);
    return ejt_healthy(f, i, ts);
}

static int ejt_case_soak_raw_edges(void)
{
    static const struct {
        const char *name, *reason;
        int count;
        ejt_edit edit;
    } cases[] = {
        {"sk_age_overflow", "timestamp_difference_out_of_range", 169, ejt_soak_min_ts},
        {"sk_embedded_nul", "embedded_nul_in_evidence_file", 170, ejt_soak_embedded_nul},
    };
    int failures = 0;
    TEST("soak: overflowing sample age and embedded NUL bytes refuse the ledger") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char dir[600];
            ejt_path(dir, sizeof(dir), cases[i].name);
            ASSERT(ejt_soak_ledger(dir, cases[i].count, cases[i].edit));
            ASSERT(ejt_soak_judge(dir, 168, EJT_FRESH, true));
            printf("%s soak-evidence: VERDICT=%s reason=%s\n",
                   cases[i].name, g_res.verdict, g_res.reason);
            ASSERT(ejt_is("INSUFFICIENT", 2) && strcmp(g_res.reason, cases[i].reason) == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* ── parity with the soak script ─────────────────────────────────────── */

static bool ejt_script_text(const char *dir, int64_t now, char *out, size_t cap)
{
    char dir_arg[700], now_arg[64];
    const char *argv[] = {"env",   now_arg, dir_arg, "bash",
                          "tools/scripts/soak_evidence.sh", "judge",
                          "--window-hours", "168", NULL};
    (void)snprintf(dir_arg, sizeof(dir_arg), "ZCL_SOAK_EVIDENCE_DIR=%s", dir);
    (void)snprintf(now_arg, sizeof(now_arg), "ZCL_SOAK_NOW=%lld", (long long)now);
    (void)zcl_spawn_capture(argv, out, cap, 20000);
    return out[0] != '\0';
}

static int ejt_case_soak_parity(void)
{
    static const struct {
        const char *name;
        int count;
        ejt_edit edit;
        int64_t now;
    } cases[] = {
        {"pr_green", 169, ejt_recycle, EJT_FRESH},
        {"pr_nr_missing", 169, ejt_missing_restart_count, EJT_FRESH},
        {"pr_aet_missing", 169, ejt_missing_active_time, EJT_FRESH},
        {"pr_future_aet", 169, ejt_future_active_time, EJT_FRESH},
        {"pr_boundary_aet", 169, ejt_boundary_active_time, EJT_FRESH},
        {"pr_outside", 170, ejt_missing_outside_window, EJT_FRESH + 3600},
        {"pr_short", 12, ejt_healthy, EJT_SOAK_BASE + 11 * 3600 + 60},
        {"pr_hole", 169, ejt_hole, EJT_FRESH},
        {"pr_down", 169, ejt_soak_down, EJT_FRESH},
        {"pr_swap", 169, ejt_swap, EJT_FRESH},
        {"pr_amb", 169, ejt_ambiguous, EJT_FRESH},
        {"pr_stale", 169, ejt_healthy, EJT_FRESH + 2592000},
    };
    int failures = 0;
    TEST("soak: the C judge prints the same report as soak_evidence.sh judge "
         "on the same ledgers") {
        static char script[ZCL_JUDGE_TEXT_MAX];
        char dir[600];
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            ejt_path(dir, sizeof(dir), cases[i].name);
            ASSERT(ejt_soak_ledger(dir, cases[i].count, cases[i].edit));
            ASSERT(ejt_script_text(dir, cases[i].now, script, sizeof(script)));
            ASSERT(ejt_soak_judge(dir, 168, cases[i].now, false));
            if (strcmp(script, g_res.text) != 0)
                printf("--- script\n%s--- c\n%s", script, g_res.text);
            ASSERT(strcmp(script, g_res.text) == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static bool ejt_env_dup(const char *name, char **out)
{
    const char *v = getenv(name);
    *out = v ? strdup(v) : NULL;
    return !v || *out != NULL;
}

static int ejt_env_restore(const char *name, const char *saved)
{
    return saved ? setenv(name, saved, 1) : unsetenv(name);
}

static bool ejt_default_dir_probe(const char *home, char *path, size_t path_cap,
                                  char *script, size_t script_cap,
                                  struct zcl_soak_judge_opts *opts)
{
    char err[128], now_s[32];
    char *saved_home = NULL, *saved_dir = NULL, *saved_now = NULL;
    bool ok = ejt_env_dup("HOME", &saved_home) &&
              ejt_env_dup("ZCL_SOAK_EVIDENCE_DIR", &saved_dir) &&
              ejt_env_dup("ZCL_SOAK_NOW", &saved_now);
    script[0] = '\0';
    if (ok) {
        const char *argv[] = {"bash", "tools/scripts/soak_evidence.sh",
                              "judge", "--window-hours", "168", NULL};
        (void)snprintf(now_s, sizeof(now_s), "%lld", (long long)EJT_FRESH);
        ok = unsetenv("ZCL_SOAK_EVIDENCE_DIR") == 0 &&
             setenv("HOME", home, 1) == 0 &&
             setenv("ZCL_SOAK_NOW", now_s, 1) == 0 &&
             zcl_soak_judge_defaults(opts, path, path_cap, err, sizeof(err)) &&
             zcl_soak_judge(opts, &g_res);
        if (ok)
            (void)zcl_spawn_capture(argv, script, script_cap, 20000);
        int restored = ejt_env_restore("HOME", saved_home) |
                       ejt_env_restore("ZCL_SOAK_EVIDENCE_DIR", saved_dir) |
                       ejt_env_restore("ZCL_SOAK_NOW", saved_now);
        ok = ok && restored == 0;
    }
    free(saved_home);
    free(saved_dir);
    free(saved_now);
    return ok;
}

static int ejt_case_soak_default_dir_parity(void)
{
    int failures = 0;
    TEST("soak: default evidence dir resolves identically in C and soak_evidence.sh") {
        char home[600], local_dir[620], state_dir[640], ev_dir[700], want_file[740];
        char path[740];
        static char script[ZCL_JUDGE_TEXT_MAX];
        struct zcl_soak_judge_opts opts;
        ejt_path(home, sizeof(home), "soak_default_home");
        (void)snprintf(local_dir, sizeof(local_dir), "%s/.local", home);
        (void)snprintf(state_dir, sizeof(state_dir), "%s/.local/state", home);
        (void)snprintf(ev_dir, sizeof(ev_dir),
                       "%s/.local/state/z23-soak-evidence", home);
        (void)snprintf(want_file, sizeof(want_file), "%s/evidence.jsonl", ev_dir);
        ASSERT(mkdir(home, 0700) == 0 && mkdir(local_dir, 0700) == 0 &&
               mkdir(state_dir, 0700) == 0);
        ASSERT(ejt_soak_ledger(ev_dir, 169, ejt_healthy));
        ASSERT(ejt_default_dir_probe(home, path, sizeof(path), script,
                                     sizeof(script), &opts));
        ASSERT(strcmp(path, want_file) == 0 && strcmp(opts.file, want_file) == 0);
        ASSERT(ejt_is("MET", 0));
        ASSERT(strstr(script, want_file) != NULL && strcmp(script, g_res.text) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_integer_parser_boundaries(void)
{
    int failures = 0;
    struct ej_num n;
    TEST("evidence judge: integer reader preserves valid JSON delimiters and "
         "refuses malformed or out-of-range integer tokens") {
        n = ej_field_num("{\"n\":-9223372036854775808}", "n", false);
        ASSERT(n.kind == EJ_NUM && n.n == INT64_MIN);
        n = ej_field_num("{\"n\":9223372036854775807,\"next\":0}", "n", false);
        ASSERT(n.kind == EJ_NUM && n.n == INT64_MAX);
        n = ej_field_num("{\"n\":0 }", "n", false);
        ASSERT(n.kind == EJ_NUM && n.n == 0);
        n = ej_field_num("{\"n\":-1\r\n}", "n", false);
        ASSERT(n.kind == EJ_NUM && n.n == -1);
        n = ej_field_num("{\"n\":null}", "n", true);
        ASSERT(n.kind == EJ_NULL);
        ASSERT(ej_field_num("{\"n\":9223372036854775808}", "n", false).kind == EJ_MISSING);
        ASSERT(ej_field_num("{\"n\":-9223372036854775809}", "n", false).kind == EJ_MISSING);
        ASSERT(ej_field_num("{\"n\":2000000000x}", "n", false).kind == EJ_MISSING);
        ASSERT(ej_field_num("{\"n\":2000000000.5}", "n", false).kind == EJ_MISSING);
        ASSERT(ej_field_num("{\"n\":2000000000e0}", "n", false).kind == EJ_MISSING);
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_age_overflow(void)
{
    char led[600], row[900];
    int failures = 0;
    ejt_path(led, sizeof(led), "sw_age_overflow.jsonl");
    TEST("stopwatch: an unrepresentable signed row age refuses before "
         "arithmetic can overflow") {
        ejt_row(row, sizeof(row),
                "{\"ts\":-9223372036854775808,\"verdict\":\"pass\"}\n");
        ASSERT(ejt_write(led, row, "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ASSERT(strcmp(g_res.reason, "last_sample_age_unrepresentable") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_integer_boundaries(void)
{
    char led[600];
    int failures = 0;
    ejt_path(led, sizeof(led), "sw_integer_bounds.jsonl");
    TEST("stopwatch: malformed integer timestamp tokens remain stale") {
        ASSERT(ejt_write(led, "{\"ts\":9223372036854775808,\"verdict\":\"pass\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ASSERT(strcmp(g_res.reason, "malformed_last_line_no_ts") == 0);
        ASSERT(ejt_write(led, "{\"ts\":-9223372036854775809,\"verdict\":\"pass\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ASSERT(strcmp(g_res.reason, "malformed_last_line_no_ts") == 0);
        ASSERT(ejt_write(led, "{\"ts\":2000000000x,\"verdict\":\"pass\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ASSERT(strcmp(g_res.reason, "malformed_last_line_no_ts") == 0);
        ASSERT(ejt_write(led, "{\"ts\":2000000000.5,\"verdict\":\"pass\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ASSERT(strcmp(g_res.reason, "malformed_last_line_no_ts") == 0);
        ASSERT(ejt_write(led, "{\"ts\":2000000000e0,\"verdict\":\"pass\"}\n", "wb"));
        ASSERT(ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ASSERT(strcmp(g_res.reason, "malformed_last_line_no_ts") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_signed_age_boundaries(void)
{
    char led[600], row[900];
    int failures = 0;
    ejt_path(led, sizeof(led), "sw_integer_bounds.jsonl");
    TEST("stopwatch: signed timestamp ages preserve their boundary contracts") {
        ejt_row(row, sizeof(row), "{\"ts\":1999000000,\"verdict\":\"pass\"}\n");
        ASSERT(ejt_write(led, row, "wb") && ejt_sw(led, NULL, NULL) && ejt_is("PASS", 0));
        ejt_row(row, sizeof(row), "{\"ts\":1998999999,\"verdict\":\"pass\"}\n");
        ASSERT(ejt_write(led, row, "wb") && ejt_sw(led, NULL, NULL) && ejt_is("STALE", 2));
        ejt_row(row, sizeof(row), "{\"ts\":2001000001,\"verdict\":\"pass\"}\n");
        ASSERT(ejt_write(led, row, "wb") && ejt_sw(led, NULL, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("age_-1000001s"));
        ejt_row(row, sizeof(row), "{\"ts\":2000000001,\"verdict\":\"pass\"}\n");
        ASSERT(ejt_write(led, row, "wb") && ejt_sw(led, NULL, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("age_-1s"));
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_oracle_distance_boundaries(void)
{
    char led[600], slo[600], row[900];
    int failures = 0;
    ejt_path(led, sizeof(led), "sw_integer_bounds.jsonl");
    ejt_path(slo, sizeof(slo), "sw_oracle_bounds.jsonl");
    TEST("stopwatch: oracle timestamp distances preserve their boundary contracts") {
        ejt_row(row, sizeof(row), "{\"ts\":2000000000,\"verdict\":\"pass\"}\n");
        ASSERT(ejt_write(led, row, "wb"));
        ejt_row(row, sizeof(row), "{\"ts\":-9223372036854775808,\"oracle_height\":3200000}\n");
        ASSERT(ejt_write(slo, row, "wb") && ejt_sw(led, slo, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("ledger_available=false"));
        ejt_row(row, sizeof(row), "{\"ts\":1999996401,\"oracle_height\":3100000}\n");
        ASSERT(ejt_write(slo, row, "wb") && ejt_sw(led, slo, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("ledger_available=true"));
        ejt_row(row, sizeof(row), "{\"ts\":2000003599,\"oracle_height\":3100000}\n");
        ASSERT(ejt_write(slo, row, "wb") && ejt_sw(led, slo, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("ledger_available=true"));
        ejt_row(row, sizeof(row), "{\"ts\":1999996400,\"oracle_height\":3100000}\n");
        ASSERT(ejt_write(slo, row, "wb") && ejt_sw(led, slo, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("ledger_available=false"));
        ejt_row(row, sizeof(row), "{\"ts\":2000003600,\"oracle_height\":3100000}\n");
        ASSERT(ejt_write(slo, row, "wb") && ejt_sw(led, slo, NULL) && ejt_is("PASS", 0));
        ASSERT(ejt_has("ledger_available=false"));
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_oracle_path(void)
{
    int failures = 0;
    TEST("stopwatch: an environment-selected ledger cannot alias its 511-byte prefix") {
        char dir[520], ledger[514], hist[600];
        ejt_path(dir, sizeof(dir), "sw_long_path");
        ASSERT(mkdir(dir, 0700) == 0);
        while (strlen(dir) < 380) {
            strcat(dir, "/0123456789abcdef0123456789abcdef");
            ASSERT(mkdir(dir, 0700) == 0);
        }
        size_t n = strlen(dir);
        ASSERT(n < 510);
        memcpy(ledger, dir, n);
        ledger[n++] = '/';
        memset(ledger + n, 'x', 511 - n);
        ledger[511] = '\0';
        ASSERT(ejt_write(ledger, "{\"ts\":2000000000,\"oracle_height\":3100000}\n", "wb"));
        strcat(ledger, "y");
        ASSERT(ejt_write(ledger, "{\"ts\":2000000000,\"oracle_height\":3200000}\n", "wb"));
        ejt_path(hist, sizeof(hist), "sw_long_path_history");
        ASSERT(ejt_write(hist, "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":3100000}\n", "wb"));

        struct json_value input = {0};
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "history", hist));
        ASSERT(json_push_kv_int(&input, "now", EJT_NOW));
        const char *name = "ZCL_STOPWATCH_SLO_LEDGER";
        const char *old = getenv(name);
        char *saved = old ? strdup(old) : NULL;
        ASSERT(!old || saved);
        ASSERT(setenv(name, ledger, 1) == 0);
        struct zcl_command_request request = {.input = &input};
        struct zcl_command_reply reply;
        zcl_native_handle_ops_stopwatch_judge(&request, &reply);
        int restored = saved ? setenv(name, saved, 1) : unsetenv(name);
        free(saved);
        const struct json_value *v = json_get(&reply.data, "verdict");
        bool lagged = v && v->type == JSON_STR && strcmp(json_get_str(v), "LAGGING_FIXTURE") == 0;
        zcl_command_reply_free(&reply);
        json_free(&input);
        ASSERT(restored == 0 && lagged);
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_peak_rss_budget(void)
{
    int failures = 0;
    const int64_t budget = 1610612736LL; /* 1.5 GiB */
    TEST("stopwatch: peak_rss_bytes budget enforces RSS_OVER_BUDGET and INCOMPLETE") {
        char hist[PATH_MAX];
        ejt_path(hist, sizeof(hist), "sw-rss-ok.jsonl");
        ASSERT(ejt_write(hist,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":3100000,"
            "\"peak_rss_bytes\":1400000000}\n", "wb"));
        struct zcl_stopwatch_judge_opts o = {
            .history = hist, .max_age_secs = 86400,
            .checkpoint_height = 3056758, .oracle_lag_budget = 2000,
            .oracle_max_age_secs = 3600, .max_peak_rss_bytes = budget,
            .now_unix = EJT_NOW,
        };
        ASSERT(zcl_stopwatch_judge(&o, &g_res));
        ASSERT(ejt_is("PASS", 0) && ejt_has("last_run_verdict_pass_age_0s"));

        ASSERT(ejt_write(hist,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":3100000,"
            "\"peak_rss_bytes\":1700000000}\n", "wb"));
        ASSERT(zcl_stopwatch_judge(&o, &g_res));
        ASSERT(ejt_is("RSS_OVER_BUDGET", 1) &&
               ejt_has("peak_rss_1700000000_gt_budget_1610612736"));

        ASSERT(ejt_write(hist,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":3100000}\n",
            "wb"));
        ASSERT(zcl_stopwatch_judge(&o, &g_res));
        ASSERT(ejt_is("INCOMPLETE", 1) &&
               ejt_has("missing_or_invalid_peak_rss_bytes"));

        ASSERT(ejt_write(hist,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":3100000,"
            "\"peak_rss_bytes\":1000,\"peak_rss_bytes\":2000}\n", "wb"));
        ASSERT(zcl_stopwatch_judge(&o, &g_res));
        ASSERT(ejt_is("STALE", 2) && ejt_has("ambiguous_last_row"));
        PASS();
    } _test_next:;
    return failures;
}

static int ejt_case_sw_peak_rss_handler(void)
{
    int failures = 0;
    const int64_t budget = 1610612736LL; /* 1.5 GiB */
    TEST("stopwatch: native handler honors max_peak_rss_bytes and refuses negative") {
        char hist[PATH_MAX];
        ejt_path(hist, sizeof(hist), "sw-rss-cmd.jsonl");
        ASSERT(ejt_write(hist,
            "{\"ts\":2000000000,\"verdict\":\"pass\",\"final_network_tip\":3100000,"
            "\"peak_rss_bytes\":1700000000}\n", "wb"));
        struct json_value input = {0};
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "history", hist));
        ASSERT(json_push_kv_int(&input, "now", EJT_NOW));
        ASSERT(json_push_kv_int(&input, "max_peak_rss_bytes", budget));
        struct zcl_command_request req = {.input = &input};
        struct zcl_command_reply reply;
        zcl_native_handle_ops_stopwatch_judge(&req, &reply);
        const struct json_value *v = json_get(&reply.data, "verdict");
        bool over = v && v->type == JSON_STR &&
                    strcmp(json_get_str(v), "RSS_OVER_BUDGET") == 0;
        zcl_command_reply_free(&reply);
        json_free(&input);
        ASSERT(over);

        json_init(&input);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "history", hist));
        ASSERT(json_push_kv_int(&input, "now", EJT_NOW));
        ASSERT(json_push_kv_int(&input, "max_peak_rss_bytes", -1));
        req.input = &input;
        zcl_native_handle_ops_stopwatch_judge(&req, &reply);
        bool rejected = reply.exit_code == ZCL_COMMAND_EXIT_INVALID;
        zcl_command_reply_free(&reply);
        json_free(&input);
        ASSERT(rejected);
        PASS();
    } _test_next:;
    return failures;
}

int test_evidence_judge(void);
int test_evidence_judge(void)
{
    int failures = 0;
    test_make_tmpdir(g_root, sizeof(g_root), "evidence_judge", "root");
    failures += ejt_case_sw_passes();
    failures += ejt_case_sw_fixture_gates();
    failures += ejt_case_sw_oracle_tail();
    failures += ejt_case_sw_qualify();
    failures += ejt_case_sw_history_fields();
    failures += ejt_case_sw_missing_artifact();
    failures += ejt_case_sw_proof_shapes();
    failures += ejt_case_sw_stale();
    failures += ejt_case_integer_parser_boundaries();
    failures += ejt_case_sw_age_overflow();
    failures += ejt_case_sw_integer_boundaries();
    failures += ejt_case_sw_signed_age_boundaries();
    failures += ejt_case_sw_oracle_distance_boundaries();
    failures += ejt_case_sw_oracle_path();
    failures += ejt_case_sw_peak_rss_budget();
    failures += ejt_case_sw_peak_rss_handler();
    failures += ejt_case_sw_streaks();
    failures += ejt_case_sw_skip_classes();
    failures += ejt_case_soak_verdicts();
    failures += ejt_case_soak_identity_posture();
    failures += ejt_case_height_bounds();
    failures += ejt_case_soak_fail_closed();
    failures += ejt_case_soak_window_edges();
    failures += ejt_case_soak_raw_edges();
    failures += ejt_case_soak_parity();
    failures += ejt_case_soak_default_dir_parity();
    (void)test_rm_rf_recursive(g_root);
    if (failures == 0)
        printf("test_evidence_judge: all passed\n");
    else
        printf("test_evidence_judge: %d FAILED\n", failures);
    return failures;
}

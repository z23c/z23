/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ACCEPTANCE BAR for fleet goal C8 (tools/command/native_parity_judge.c and
 * rc_c8 in native_fleet_goals_receipts.c): the row is graded from parity.jsonl
 * in the soak evidence dir. A clean 168 h ledger passes, one hash mismatch
 * fails naming the height, and every observation shortfall is unmeasured.
 */

#include "test/test_core.h"

#include "command/native_evidence_judge.h"
#include "command/native_fleet_goals.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FGP_NOW INT64_C(1800000000)
#define FGP_H 3600

/* One ledger row per hour from `base`; hour `bad` (or -1) mismatches and
 * hours skip_from..skip_to (or -1) are absent. */
static bool fgp_ledger(const char *path, int64_t base, int count, int bad,
                       int skip_from, int skip_to)
{
    FILE *f = fopen(path, "wb");
    bool ok = f != NULL;
    for (int i = 0; ok && i < count; i++) {
        bool mism = i == bad;
        if (i >= skip_from && i <= skip_to)
            continue;
        ok = fprintf(f,
                     "{\"ts\":%lld,\"height\":%d,\"our_hash\":\"%064d\","
                     "\"oracle_hash\":\"%064d\",\"match\":%s,"
                     "\"source\":\"rpc-getblockhash\",\"ok\":true}\n",
                     (long long)(base + (int64_t)i * FGP_H), 3000000 + i, 1,
                     mism ? 2 : 1, mism ? "false" : "true") > 0;
    }
    return f && fclose(f) == 0 && ok;
}

static void fgp_options(struct zcl_goals_options *o, const char *dir)
{
    memset(o, 0, sizeof(*o));
    o->now_unix = FGP_NOW;
    o->skip_probes = true;
    o->hosts_given = true;
    o->repo = ".";
    o->soak_dir = dir;
}

static bool fgp_has(const char *haystack, const char *needle)
{
    return strstr(haystack, needle) != NULL;
}

#define FGP_HASH_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define FGP_HASH_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define FGP_LOCAL ",\"local_utxo_sha3\":\"" FGP_HASH_A "\""
#define FGP_ORACLE_A ",\"oracle_utxo_sha3\":\"" FGP_HASH_A "\""
#define FGP_ORACLE_B ",\"oracle_utxo_sha3\":\"" FGP_HASH_B "\""
#define FGP_CANDIDATE_A ",\"candidate_sha256\":\"" FGP_HASH_A "\""
#define FGP_CANDIDATE_B ",\"candidate_sha256\":\"" FGP_HASH_B "\""
#define FGP_EXACT ",\"exact_tier\":\"match\""

static bool fgp_exact_ledger(const char *file, const char *first, const char *last)
{
    const char *const suffix[] = {first, "", last};
    FILE *f = fopen(file, "wb");
    if (!f)
        return false;
    bool ok = true;
    for (int i = 0; i < 3; i++)
        ok = fprintf(f, "{\"ts\":%lld,\"height\":%d,"
                     "\"our_hash\":\"" FGP_HASH_A "\","
                     "\"oracle_hash\":\"" FGP_HASH_A "\","
                     "\"match\":true,\"ok\":true%s}\n",
                     (long long)(FGP_NOW - (2 - i) * FGP_H), 100 + i,
                     suffix[i]) > 0 && ok;
    return fclose(f) == 0 && ok;
}

static bool fgp_judge(const char *file, struct zcl_judge_result *out)
{
    struct zcl_soak_judge_opts opts = {
        .file = file, .window_hours = 2, .now_unix = FGP_NOW,
    };
    return zcl_parity_judge(&opts, out);
}

static int fgp_case_exact(const char *file)
{
    int failures = 0;
    TEST("C8: matching UTXO digests count as exact coverage alongside coarse rows") {
        struct zcl_judge_result r;
        const char *exact = FGP_EXACT FGP_LOCAL FGP_ORACLE_A FGP_CANDIDATE_A;
        ASSERT(fgp_exact_ledger(file, exact, FGP_LOCAL FGP_ORACLE_A FGP_CANDIDATE_A));
        ASSERT(fgp_judge(file, &r));
        ASSERT_STR_EQ(r.verdict, "MET");
        ASSERT_EQ(r.exit_code, 0);
        ASSERT(fgp_has(r.text, "exact_samples=2 coarse_samples=1"));
        PASS();
    } _test_next:;
    return failures;
}

static int fgp_case_refusal(const char *file, const char *name,
                            const char *first, const char *last,
                            const char *reason)
{
    int failures = 0;
    TEST(name) {
        struct zcl_judge_result r;
        ASSERT(fgp_exact_ledger(file, first, last));
        ASSERT(fgp_judge(file, &r));
        ASSERT_EQ(r.exit_code, 1);
        ASSERT_STR_EQ(r.verdict, "NOT_MET");
        ASSERT_STR_EQ(r.reason, reason);
        PASS();
    } _test_next:;
    return failures;
}

static int fgp_case_exact_refusals(const char *file)
{
    const char *exact = FGP_EXACT FGP_LOCAL FGP_ORACLE_A FGP_CANDIDATE_A;
    const struct {
        const char *name, *first, *last, *reason;
    } cases[] = {
        {"C8: same-block UTXO mismatch refuses despite matching block hashes",
         exact, FGP_EXACT FGP_LOCAL FGP_ORACLE_B FGP_CANDIDATE_A,
         "utxo_sha3_mismatch_height_102_ours_" FGP_HASH_A "_oracle_" FGP_HASH_B},
        {"C8: exact rows refuse candidate identity drift across a coarse row",
         exact, FGP_EXACT FGP_LOCAL FGP_ORACLE_A FGP_CANDIDATE_B,
         "candidate_sha256_changed_height_102"},
        {"C8: coarse rows also pin candidate identity across a missing identity",
         FGP_CANDIDATE_A, FGP_CANDIDATE_B, "candidate_sha256_changed_height_102"},
        {"C8: an explicit exact mismatch also refuses",
         exact, ",\"exact_tier\":\"mismatch\"" FGP_LOCAL FGP_ORACLE_A FGP_CANDIDATE_A,
         "utxo_sha3_mismatch_height_102_ours_" FGP_HASH_A "_oracle_" FGP_HASH_A},
        {"C8: malformed candidate SHA256 refuses", exact,
         FGP_EXACT FGP_LOCAL FGP_ORACLE_A ",\"candidate_sha256\":\"xyz\"",
         "malformed_parity_sample_candidate_sha256"},
        {"C8: candidate SHA256 with a non-hex character refuses", exact,
         FGP_EXACT FGP_LOCAL FGP_ORACLE_A ",\"candidate_sha256\":\""
                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaag\"",
         "malformed_parity_sample_candidate_sha256"},
        {"C8: malformed UTXO SHA3 refuses", exact,
         FGP_EXACT FGP_LOCAL ",\"oracle_utxo_sha3\":\"" FGP_HASH_A "0\"" FGP_CANDIDATE_A,
         "malformed_parity_sample_oracle_utxo_sha3"},
        {"C8: duplicate candidate SHA256 refuses even with escaped keys", exact,
         FGP_EXACT FGP_LOCAL FGP_ORACLE_A FGP_CANDIDATE_A
                   ", \"candidate_sha25\\u0036\" : \"" FGP_HASH_A "\"",
         "duplicate_parity_field_ts_1800000000"},
        {"C8: duplicate coarse match fields refuse", exact,
         FGP_EXACT FGP_LOCAL FGP_ORACLE_A FGP_CANDIDATE_A ", \"match\" : false",
         "duplicate_parity_field_ts_1800000000"},
        {"C8: an exact result requires both commitments", exact,
         FGP_EXACT FGP_LOCAL FGP_CANDIDATE_A, "malformed_parity_sample_oracle_utxo_sha3"},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        failures += fgp_case_refusal(file, cases[i].name, cases[i].first,
                                     cases[i].last, cases[i].reason);
    return failures;
}

static int fgp_case_coarse(const char *file)
{
    int failures = 0;
    TEST("C8: legacy coarse rows still meet parity without exact fields") {
        struct zcl_judge_result r;
        ASSERT(fgp_exact_ledger(file, "", ""));
        ASSERT(fgp_judge(file, &r));
        ASSERT_STR_EQ(r.verdict, "MET");
        ASSERT_EQ(r.exit_code, 0);
        ASSERT(fgp_has(r.text, "exact_samples=0 coarse_samples=3"));
        PASS();
    } _test_next:;
    return failures;
}

static int fgp_case_none(const char *dir)
{
    int failures = 0;
    struct zcl_goals_options o;
    fgp_options(&o, dir);
    TEST("C8: no parity ledger is unmeasured and names the producer") {
        struct zcl_goal_result r = zcl_goals_measure(&o, "C8");
        ASSERT(r.grade == ZCL_GOAL_UNMEASURED);
        ASSERT(fgp_has(r.evidence, "needs 168 h of observation, have 0 h"));
        ASSERT(fgp_has(r.next, "z23-dev fleet parity sample"));
        PASS();
    } _test_next:;
    return failures;
}

static int fgp_case_pass_fail(const char *dir, const char *file)
{
    int failures = 0;
    struct zcl_goals_options o;
    const int64_t base = FGP_NOW - INT64_C(168) * FGP_H - 60;
    fgp_options(&o, dir);
    TEST("C8: 168 h all matching passes; one mismatch fails with its height "
         "and both hashes") {
        struct zcl_goal_result r;
        ASSERT(fgp_ledger(file, base, 169, -1, -1, -1));
        r = zcl_goals_measure(&o, "C8");
        ASSERT(r.grade == ZCL_GOAL_PASS);
        ASSERT(fgp_has(r.evidence, "MET over 168.0 h"));
        ASSERT(fgp_ledger(file, base, 169, 60, -1, -1));
        r = zcl_goals_measure(&o, "C8");
        ASSERT(r.grade == ZCL_GOAL_FAIL);
        ASSERT(fgp_has(r.evidence, "height_3000060"));
        ASSERT(fgp_has(r.evidence, "0000000000000000000000000000000000000000"
                                   "000000000000000001"));
        ASSERT(fgp_has(r.evidence, "0000000000000000000000000000000000000000"
                                   "000000000000000002"));
        PASS();
    } _test_next:;
    return failures;
}

static int fgp_case_unmeasured(const char *dir, const char *file)
{
    int failures = 0;
    struct zcl_goals_options o;
    const int64_t base = FGP_NOW - INT64_C(168) * FGP_H - 60;
    fgp_options(&o, dir);
    TEST("C8: a 3 h gap, a stale tail and a short clean window are all "
         "unmeasured") {
        struct zcl_goal_result r;
        ASSERT(fgp_ledger(file, base, 169, -1, 50, 52));
        r = zcl_goals_measure(&o, "C8");
        ASSERT(r.grade == ZCL_GOAL_UNMEASURED);
        ASSERT(fgp_has(r.evidence, "sampling_hole"));
        ASSERT(fgp_ledger(file, base - 3 * 86400, 169, -1, -1, -1));
        r = zcl_goals_measure(&o, "C8");
        ASSERT(r.grade == ZCL_GOAL_UNMEASURED);
        ASSERT(fgp_has(r.evidence, "stale"));
        ASSERT(fgp_ledger(file, FGP_NOW - 100 * FGP_H, 101, -1, -1, -1));
        r = zcl_goals_measure(&o, "C8");
        ASSERT(r.grade == ZCL_GOAL_UNMEASURED);
        ASSERT(fgp_has(r.evidence, "needs 168 h of observation, have 100.0 h"));
        PASS();
    } _test_next:;
    return failures;
}

int test_fleet_goals_parity(void);
int test_fleet_goals_parity(void)
{
    int failures = 0;
    char root[512], dir[600], file[700];
    test_make_tmpdir(root, sizeof(root), "fleet_goals_parity", "root");
    (void)snprintf(dir, sizeof(dir), "%s/soak", root);
    (void)snprintf(file, sizeof(file), "%s/parity.jsonl", dir);
    (void)mkdir(dir, 0700);
    failures += fgp_case_none(dir);
    failures += fgp_case_pass_fail(dir, file);
    failures += fgp_case_unmeasured(dir, file);
    failures += fgp_case_exact(file);
    failures += fgp_case_exact_refusals(file);
    failures += fgp_case_coarse(file);
    (void)test_rm_rf_recursive(root);
    if (failures == 0)
        printf("test_fleet_goals_parity: all passed\n");
    else
        printf("test_fleet_goals_parity: %d FAILED\n", failures);
    return failures;
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: round-trip and fail-closed proofs for volunteer contribution schemas. */
#include "command/native_contrib_schema.h"
#include "contrib_schema_fixture.h"
#include "json/json.h"

extern int contrib_schema_cases(void);
extern int contrib_area_router_cases(void);

static int g_fail;

#define ROUND(parse, emit, T, raw, label)                                      \
    do {                                                                       \
        struct json_value in_;                                                 \
        struct json_value out_;                                                \
        struct json_value again_;                                              \
        struct T a_;                                                           \
        struct T b_;                                                           \
        char err_[80];                                                         \
        char buf_[4096];                                                       \
        size_t n_;                                                             \
        json_init(&in_);                                                       \
        json_init(&out_);                                                      \
        json_init(&again_);                                                    \
        CKP(label, "read", json_read(&in_, (raw), strlen(raw)));               \
        CKP(label, "parse", parse(&in_, &a_, err_, sizeof err_));              \
        CKP(label, "emit", emit(&a_, &out_));                                  \
        n_ = json_write(&out_, buf_, sizeof buf_);                             \
        CKP(label, "write", n_ > 0 && n_ < sizeof buf_);                       \
        CKP(label, "reread", n_ < sizeof buf_ && json_read(&again_, buf_, n_)); \
        CKP(label, "reparse", parse(&again_, &b_, err_, sizeof err_));         \
        CKP(label, "same", memcmp(&a_, &b_, sizeof a_) == 0);                  \
        json_free(&in_);                                                       \
        json_free(&out_);                                                      \
        json_free(&again_);                                                    \
    } while (0)

#define EXPECT(parse, T, raw, why)                                             \
    do {                                                                       \
        struct json_value v_;                                                  \
        struct T o_;                                                           \
        struct T z_;                                                           \
        char err_[80];                                                         \
        json_init(&v_);                                                        \
        memset(&o_, 0, sizeof o_);                                             \
        memset(&z_, 0, sizeof z_);                                             \
        CK(why, json_read(&v_, (raw), strlen(raw)) &&                          \
                !parse(&v_, &o_, err_, sizeof err_) &&                         \
                strcmp(err_, (why)) == 0 && memcmp(&o_, &z_, sizeof o_) == 0); \
        json_free(&v_);                                                        \
    } while (0)

static void round_one_job(const char *area, const char *diff, const char *path,
                          const char *off, int ttl, int att, int tok,
                          const char *reserved, const char *label)
{
    char raw[1600];
    job_raw(raw, sizeof raw, area, diff, H40, path, off, ttl, att, tok,
            reserved);
    ROUND(zcl_contrib_job_parse, zcl_contrib_job_to_json, zcl_contrib_job,
          raw, label);
}

static void round_one_claim(int seq, const char *mode, const char *progress,
                            const char *label)
{
    char raw[1200];
    claim_raw(raw, sizeof raw, seq, mode, progress);
    ROUND(zcl_contrib_claim_parse, zcl_contrib_claim_to_json,
          zcl_contrib_claim, raw, label);
}

static void round_one_verdict(const char *status, const char *review,
                              const char *landed, const char *label)
{
    char raw[1600];
    verdict_raw(raw, sizeof raw, status, review, landed);
    ROUND(zcl_contrib_verdict_parse, zcl_contrib_verdict_to_json,
          zcl_contrib_verdict, raw, label);
}

static void round_one_policy(const char *pins, const char *areas,
                             const char *allow, const char *deny,
                             const char *mode, int conc, int tokens,
                             const char *email, const char *label)
{
    char raw[1600];
    policy_raw(raw, sizeof raw, pins, areas, allow, deny, mode, conc, tokens,
               email);
    ROUND(zcl_contrib_worker_policy_parse, zcl_contrib_worker_policy_to_json,
          zcl_contrib_worker_policy, raw, label);
}

static void rounds(void)
{
    round_one_job("crypto-tests", "M", PATH_OK, "true", 900, 3, 1000, H64A,
                  "job");
    round_one_job("review-audit", "L", "docs/README.md", "false", 300, 1, 0,
                  "", "job-open");
    round_one_claim(1, "patch-only-offload", "", "claim1");
    round_one_claim(2, "full-local", H64P, "claim2");
    round_one_verdict("needs_repair", "skipped", "", "verdict-repair");
    round_one_verdict("landed", "approve", H40L, "verdict-landed");
    round_one_verdict("rejected", "reject", "", "verdict-reject");
    round_one_policy("\"" H64A "\"", "\"crypto-tests\",\"docs-claims\"",
                     "\"tools/command/**\",\"docs/**\"",
                     "\"tools/command/native_dev_land.c\"",
                     "patch-only-offload", 2, 5000, "false", "policy");
    round_one_policy("\"" H64A "\",\"" H64B "\"", "\"win32-portability\"",
                     "\"apps/**\"", "", "full-local", 4, 0, "true",
                     "policy-open");
}

static void ej(const char *area, const char *diff, const char *base,
               const char *path, int ttl, int att, int tok,
               const char *reserved, const char *why)
{
    char raw[1600];
    job_raw(raw, sizeof raw, area, diff, base, path, "true", ttl, att, tok,
            reserved);
    EXPECT(zcl_contrib_job_parse, zcl_contrib_job, raw, why);
}

static void ec(int seq, const char *mode, const char *progress, const char *why)
{
    char raw[1200];
    claim_raw(raw, sizeof raw, seq, mode, progress);
    EXPECT(zcl_contrib_claim_parse, zcl_contrib_claim, raw, why);
}

static void ev(const char *status, const char *review, const char *landed,
               const char *why)
{
    char raw[1600];
    verdict_raw(raw, sizeof raw, status, review, landed);
    EXPECT(zcl_contrib_verdict_parse, zcl_contrib_verdict, raw, why);
}

static void ep(const char *pins, const char *areas, const char *allow,
               int conc, const char *why)
{
    char raw[1600];
    policy_raw(raw, sizeof raw, pins, areas, allow, "", "full-local", conc,
               100, "false");
    EXPECT(zcl_contrib_worker_policy_parse, zcl_contrib_worker_policy, raw,
           why);
}

static void rejects(void)
{
    static const char *const paths[] = {
        "core/foo.c", "engine/reducer/bar.c", "contexts/wallet/baz.c",
        "../escape.c", "/abs/path.c", "tools/dev/x.c", "Makefile",
        "engine/reducer", "contexts/wallet", ""
    };
    size_t i;
    for (i = 0; i < sizeof paths / sizeof paths[0]; i++)
        ej("crypto-tests", "S", H40, paths[i], 900, 1, 10, "", "bad_path");
    ej("wallet", "M", H40, PATH_OK, 900, 3, 10, "", "bad_area");
    ej("cli-ux", "XL", H40, PATH_OK, 900, 3, 10, "", "bad_difficulty");
    ej("cli-ux", "S", "0123456789ABCDEF0123456789ABCDEF01234567", PATH_OK,
       900, 3, 10, "", "bad_base_commit");
    ej("cli-ux", "S", "0123", PATH_OK, 900, 3, 10, "", "bad_base_commit");
    ej("cli-ux", "S", H40, PATH_OK, 299, 3, 10, "", "bad_lease_ttl");
    ej("cli-ux", "S", H40, PATH_OK, 900, 6, 10, "", "bad_attempts");
    ej("cli-ux", "S", H40, PATH_OK, 900, 1, 500001, "", "bad_tokens");
    ej("cli-ux", "S", H40, PATH_OK, 900, 1, 10, H64U, "bad_reserved");
    ec(2, "full-local", "", "bad_progress");
    ec(1, "full-local", H64P, "bad_progress");
    ec(0, "full-local", "", "bad_claim_seq");
    ev("landed", "approve", "", "bad_landed_commit");
    ev("rejected", "reject", H40L, "bad_landed_commit");
    ev("needs_repair", "approve", H40L, "bad_landed_commit");
    ep("", "\"crypto-tests\"", "\"docs/**\"", 1, "bad_maintainers");
    ep("\"" H64A "\",\"" H64A "\"", "\"crypto-tests\"", "\"docs/**\"", 1,
       "duplicate_maintainer");
    ep("\"" H64A "\"", "\"crypto-tests\",\"crypto-tests\"", "\"docs/**\"", 1,
       "duplicate_area");
    ep("\"" H64U "\"", "\"crypto-tests\"", "\"docs/**\"", 1, "bad_maintainers");
    ep("\"" H64A "\"", "\"not-an-area\"", "\"docs/**\"", 1, "bad_allowed_areas");
    ep("\"" H64A "\"", "\"cli-ux\"", "\"../secret/**\"", 1, "bad_allowed_globs");
}

static void path_cases(void)
{
    CK("core refused", !zcl_contrib_path_ok("core/foo.c"));
    CK("reducer refused", !zcl_contrib_path_ok("engine/reducer/bar.c"));
    CK("reducer bare", !zcl_contrib_path_ok("engine/reducer"));
    CK("wallet refused", !zcl_contrib_path_ok("contexts/wallet/baz.c"));
    CK("wallet bare", !zcl_contrib_path_ok("contexts/wallet"));
    CK("dotdot refused", !zcl_contrib_path_ok("../escape.c"));
    CK("abs refused", !zcl_contrib_path_ok("/abs/path.c"));
    CK("slash refused", !zcl_contrib_path_ok("a\\b.c"));
    CK("control refused", !zcl_contrib_path_ok("a\nb.c"));
    CK("dot refused", !zcl_contrib_path_ok("./x.c"));
    CK("trail refused", !zcl_contrib_path_ok("tools/"));
    CK("empty refused", !zcl_contrib_path_ok(""));
    CK("null path", !zcl_contrib_path_ok(NULL));
    CK("schema path", zcl_contrib_path_ok(PATH_OK));
    CK("docs path", zcl_contrib_path_ok("docs/README.md"));
    CK("glob prefix", zcl_contrib_glob_ok("tools/command/**"));
    CK("glob exact", zcl_contrib_glob_ok("docs/README.md"));
    CK("glob star", !zcl_contrib_glob_ok("tools/*"));
    CK("glob abs", !zcl_contrib_glob_ok("/abs/**"));
    CK("glob dotdot", !zcl_contrib_glob_ok("../secret/**"));
    CK("glob null", !zcl_contrib_glob_ok(NULL));
}

static void null_args(void)
{
    char err[80];
    struct zcl_contrib_job job;
    memset(&job, 0, sizeof job);
    memset(err, 0, sizeof err);
    CK("job null out", !zcl_contrib_job_parse(NULL, NULL, err, sizeof err) &&
                       strcmp(err, "bad_args") == 0);
    CK("match null", !zcl_contrib_policy_matches_job(NULL, H64A, &job, err,
                                                     sizeof err) &&
                     strcmp(err, "bad_args") == 0);
    CK("select null", zcl_contrib_select_winner(NULL, H64N, 1, 2, NULL, 0) < 0);
    CK("select bad need",
       zcl_contrib_select_winner(&job, "zz", 1, 2, NULL, 0) < 0);
}

int test_contrib_schema(void)
{
    g_fail = 0;
    rounds();
    rejects();
    path_cases();
    null_args();
    g_fail += contrib_schema_cases();
    g_fail += contrib_area_router_cases();
    printf("contrib_schema: %s (%d)\n", g_fail ? "FAIL" : "OK", g_fail);
    return g_fail;
}

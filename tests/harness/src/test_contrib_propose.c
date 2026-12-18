/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: round-trip, endorsement and fail-closed proofs for the
 * volunteer proposal schema zcl.contrib_proposal.v1. */
#include "command/native_contrib_propose.h"
#include "command/native_contrib_schema.h"
#include "json/json.h"
#include "test/test_core.h"

#include <string.h>

#define CP_H64 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define CP_H40 "0123456789abcdef0123456789abcdef01234567"
static_assert(sizeof(CP_H64) == 65, "pub hex");
static_assert(sizeof(CP_H40) == 41, "commit hex");

enum { CPV_AREA, CPV_PUB, CPV_DIFF, CPV_GROUP, CPV_ID, CPV_TITLE, CPV_PATHS,
       CPV_COUNT };
#define CP_N(a) (sizeof (a) / sizeof (a)[0])

static void prop_fill(struct zcl_contrib_proposal *p, int kind)
{
    memset(p, 0, sizeof *p);
    p->kind = kind == ZCL_CPROP_PROBLEM ? ZCL_CPROP_PROBLEM : ZCL_CPROP_OFFER;
    strcpy(p->proposal_id, "fix.win32-build.01");
    strcpy(p->proposer_pubkey, CP_H64);
    strcpy(p->area, "win32-portability");
    strcpy(p->difficulty, "M");
    strcpy(p->owned_paths[0], "platform/ports/win32.c");
    p->owned_path_count = 1;
    strcpy(p->verify_group, "win32_port");
    strcpy(p->title, "Fix the MinGW build for platform ports");
    p->created_at = 1767000000;
}

/* Parse must refuse raw with exactly this token and a zeroed out.
 * 0 = refused correctly; 1 = accepted; 2 = other token; 3 = not zeroed. */
static int must_reject(const char *raw, const char *why)
{
    struct zcl_contrib_proposal p;
    struct zcl_contrib_proposal zero;
    char err[64] = "";
    memset(&p, 0, sizeof p);
    memset(&zero, 0, sizeof zero);
    if (zcl_contrib_proposal_parse(raw, &p, err, sizeof err)) return 1;
    if (strcmp(err, why) != 0) {
        printf("refusal token %s, want %s\n", err, why);
        return 2;
    }
    if (memcmp(&p, &zero, sizeof zero) != 0) return 3;
    return 0;
}

/* A valid proposal JSON with one field (CPV_*) replaced by val; the
 * paths slot carries a whole quoted list body. */
static void vary_json(char *raw, size_t cap, int field, const char *val)
{
    const char *f[CPV_COUNT] = {
        [CPV_AREA] = "win32-portability",
        [CPV_PUB] = CP_H64,
        [CPV_DIFF] = "M",
        [CPV_GROUP] = "win32_port",
        [CPV_ID] = "fix.win32-build.01",
        [CPV_TITLE] = "Fix the MinGW build for platform ports",
        [CPV_PATHS] = "\"platform/ports/win32.c\""
    };
    if (field >= 0 && field < CPV_COUNT) f[field] = val;
    snprintf(raw, cap,
             "{\"schema\":\"%s\",\"kind\":\"offer\",\"proposal_id\":\"%s\","
             "\"proposer_pubkey\":\"%s\",\"area\":\"%s\",\"difficulty\":\"%s\","
             "\"owned_paths\":[%s],\"verify_group\":\"%s\",\"title\":\"%s\","
             "\"created_at\":1767000000}",
             ZCL_CONTRIB_PROPOSAL_SCHEMA, f[CPV_ID], f[CPV_PUB], f[CPV_AREA],
             f[CPV_DIFF], f[CPV_PATHS], f[CPV_GROUP], f[CPV_TITLE]);
}

static size_t reject_each(int field, const char *const *vals, size_t n,
                          const char *why)
{
    char raw[2048];
    size_t i;
    size_t bad = 0;
    for (i = 0; i < n; i++) {
        vary_json(raw, sizeof raw, field, vals[i]);
        if (must_reject(raw, why) != 0) bad++;
    }
    return bad;
}

static int roundtrip_one(int kind, const char *label)
{
    struct zcl_contrib_proposal a;
    struct zcl_contrib_proposal b;
    char text[1024];
    char err[64];
    size_t n;
    int failures = 0;
    TEST_CASE(label) {
        prop_fill(&a, kind);
        n = zcl_contrib_proposal_format(&a, text, sizeof text);
        ASSERT(n > 0);
        ASSERT(n < sizeof text);
        ASSERT_EQ(text[n], '\0');
        memset(&b, 0, sizeof b);
        err[0] = '\0';
        ASSERT(zcl_contrib_proposal_parse(text, &b, err, sizeof err));
        ASSERT_STR_EQ(err, "");
        ASSERT(memcmp(&a, &b, sizeof a) == 0);
    } TEST_END
    return failures;
}

static int roundtrip_cases(void)
{
    return roundtrip_one(ZCL_CPROP_OFFER, "contrib propose offer round trip") +
           roundtrip_one(ZCL_CPROP_PROBLEM, "contrib propose problem round trip");
}

/* owned_paths lists the parser must refuse: restricted prefixes,
 * traversal, absolute, backslash, control characters, empty, and a
 * five-path list over the ZCL_CPROP_MAX_PATHS cap. */
static const char *const k_bad_path_lists[] = {
    "\"core/foo.c\"", "\"engine/reducer/x.c\"", "\"contexts/wallet/y.c\"",
    "\"Makefile\"", "\"tools/lint/a.c\"", "\".github/b.md\"",
    "\"vendor/c.c\"", "\"tools/dev/d.c\"", "\"../escape.c\"",
    "\"a/../b.c\"", "\"a/./b.c\"", "\"a//b.c\"", "\"/abs.c\"",
    "\"back\\\\slash.c\"", "\"ctrl\\u0001x.c\"", "\"\"",
    "[]", "\"a.c\",\"b.c\",\"c.c\",\"d.c\",\"e.c\""
};

static const char *const k_bad_areas[] = {
    "bogus-area", "crypto_tests", "docs claims", ""
};
static const char *const k_bad_pubs[] = {
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abc",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
    "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
};
static const char *const k_bad_diffs[] = { "X", "SS", "", "s" };
static const char *const k_bad_groups[] = {
    "Bad-Group", "win32 port", "",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
};
static const char *const k_bad_ids[] = { "UPPER", "has space", "", "a0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" };
static const char *const k_bad_titles[] = { "", "Ctrl\\u0007Title" };

static int path_reject_cases(void)
{
    int failures = 0;
    TEST_CASE("contrib propose restricted and malformed paths") {
        ASSERT_EQ(reject_each(CPV_PATHS, k_bad_path_lists, CP_N(k_bad_path_lists), "bad_path"), 0);
    } TEST_END
    return failures;
}

static int identity_reject_cases(void)
{
    int failures = 0;
    TEST_CASE("contrib propose identity rejections") {
        ASSERT_EQ(reject_each(CPV_AREA, k_bad_areas, CP_N(k_bad_areas), "bad_area"), 0);
        ASSERT_EQ(reject_each(CPV_PUB, k_bad_pubs, CP_N(k_bad_pubs), "bad_proposer"), 0);
        ASSERT_EQ(reject_each(CPV_DIFF, k_bad_diffs, CP_N(k_bad_diffs), "bad_difficulty"), 0);
        ASSERT_EQ(reject_each(CPV_GROUP, k_bad_groups, CP_N(k_bad_groups), "bad_verify_group"), 0);
        ASSERT_EQ(reject_each(CPV_ID, k_bad_ids, CP_N(k_bad_ids), "bad_proposal_id"), 0);
        ASSERT_EQ(reject_each(CPV_TITLE, k_bad_titles, CP_N(k_bad_titles), "bad_title"), 0);
    } TEST_END
    return failures;
}

/* Envelope head: schema and kind are macro parameters so a foreign
 * schema or a bad kind stays one edit away from a valid head. */
#define CP_ENV(schema, kind)                                                    \
    "{\"schema\":\"" schema "\",\"kind\":\"" kind "\","                         \
    "\"proposal_id\":\"fix.01\",\"proposer_pubkey\":\"" CP_H64 "\","            \
    "\"area\":\"cli-ux\",\"difficulty\":\"M\","                                 \
    "\"owned_paths\":[\"docs/x.md\"],\"verify_group\":\"g1\","

static const char *const k_env_cases[][2] = {
    { CP_ENV(ZCL_CONTRIB_PROPOSAL_SCHEMA, "question")
      "\"title\":\"A\",\"created_at\":1767000000}", "bad_kind" },
    { CP_ENV("zcl.contrib_proposal.v0", "offer")
      "\"title\":\"A\",\"created_at\":1767000000}", "bad_schema" },
    { CP_ENV(ZCL_CONTRIB_PROPOSAL_SCHEMA, "offer")
      "\"title\":\"A\",\"created_at\":1767000000,\"extra\":1}",
      "unknown_field" },
    { CP_ENV(ZCL_CONTRIB_PROPOSAL_SCHEMA, "offer")
      "\"title\":\"A\",\"title\":\"B\",\"created_at\":1767000000}",
      "duplicate_field" },
    { CP_ENV(ZCL_CONTRIB_PROPOSAL_SCHEMA, "offer")
      "\"created_at\":1767000000}", "bad_title" },
    { CP_ENV(ZCL_CONTRIB_PROPOSAL_SCHEMA, "offer")
      "\"title\":\"A\",\"created_at\":0}", "bad_created_at" },
    { CP_ENV(ZCL_CONTRIB_PROPOSAL_SCHEMA, "offer")
      "\"title\":\"A\",\"created_at\":-5}", "bad_created_at" },
    { "[1,2,3]", "not_object" },
    { "{\"schema\":", "bad_json" },
    { NULL, "bad_json" }
};

static int envelope_reject_cases(void)
{
    size_t i;
    int failures = 0;
    TEST_CASE("contrib propose envelope rejections") {
        for (i = 0; i < CP_N(k_env_cases); i++)
            ASSERT_EQ(must_reject(k_env_cases[i][0], k_env_cases[i][1]), 0);
    } TEST_END
    return failures;
}

/* Struct-level corruptions the JSON path cannot express: a garbage
 * enum, a broken path count, an unterminated title, a zero clock.
 * 0 = refused with the token; 1 = accepted; 2 = other token. */
static int corrupt_reject(const struct zcl_contrib_proposal *p, const char *why)
{
    char err[64] = "";
    if (zcl_contrib_proposal_validate(p, err, sizeof err)) return 1;
    if (strcmp(err, why) != 0) return 2;
    return 0;
}

static int validate_reject_cases(void)
{
    struct zcl_contrib_proposal p;
    int failures = 0;
    TEST_CASE("contrib propose struct validation rejections") {
        ASSERT_EQ(corrupt_reject(NULL, "bad_args"), 0);
        prop_fill(&p, ZCL_CPROP_OFFER);
        p.kind = (enum zcl_contrib_proposal_kind)7;
        ASSERT_EQ(corrupt_reject(&p, "bad_kind"), 0);
        prop_fill(&p, ZCL_CPROP_OFFER);
        strcpy(p.area, "bogus-area");
        ASSERT_EQ(corrupt_reject(&p, "bad_area"), 0);
        prop_fill(&p, ZCL_CPROP_OFFER);
        p.owned_path_count = 0;
        ASSERT_EQ(corrupt_reject(&p, "bad_path"), 0);
        prop_fill(&p, ZCL_CPROP_OFFER);
        p.owned_path_count = 5;
        ASSERT_EQ(corrupt_reject(&p, "bad_path"), 0);
        prop_fill(&p, ZCL_CPROP_OFFER);
        memset(p.title, 'A', sizeof p.title);
        ASSERT_EQ(corrupt_reject(&p, "bad_title"), 0);
        prop_fill(&p, ZCL_CPROP_OFFER);
        p.created_at = 0;
        ASSERT_EQ(corrupt_reject(&p, "bad_created_at"), 0);
    } TEST_END
    return failures;
}

static int endorse_offer_cases(void)
{
    struct zcl_contrib_proposal prop;
    struct zcl_contrib_job job;
    char err[64];
    int failures = 0;
    TEST_CASE("contrib propose endorsement of an offer") {
        prop_fill(&prop, ZCL_CPROP_OFFER);
        memset(&job, 0, sizeof job);
        err[0] = '\0';
        ASSERT(zcl_contrib_proposal_endorse(&prop, CP_H40, 1767001000, 0,
                                            &job, err, sizeof err));
        ASSERT_STR_EQ(err, "");
        ASSERT_STR_EQ(job.card_id, "fix-win32-build-01");
        ASSERT_EQ(job.area, ZCL_CONTRIB_AREA_WIN32_PORTABILITY);
        ASSERT_EQ(job.difficulty, ZCL_CONTRIB_DIFF_M);
        ASSERT_STR_EQ(job.base_commit, CP_H40);
        ASSERT_EQ(job.owned_path_count, 1);
        ASSERT_STR_EQ(job.owned_paths[0], "platform/ports/win32.c");
        ASSERT_STR_EQ(job.test_group, "win32_port");
        ASSERT(job.offload_ok);
        ASSERT_EQ(job.lease_ttl_s, ZCL_CPROP_RESERVE_TTL_S);
        ASSERT_EQ(job.max_attempts, 3);
        ASSERT_EQ(job.est_tokens, 0);
        ASSERT_STR_EQ(job.reserved_for, CP_H64);
        ASSERT_STR_EQ(job.summary, "Fix the MinGW build for platform ports");
        ASSERT_EQ(job.focus_count, 0);
        ASSERT_EQ(job.expires_at, 1767001000 + 3600);
        ASSERT(zcl_contrib_proposal_endorse(&prop, CP_H40, 1000, 300, &job,
                                            err, sizeof err));
        ASSERT_EQ(job.expires_at, 1300);
        ASSERT(zcl_contrib_proposal_endorse(&prop, CP_H40, 1000, 86400, &job,
                                            err, sizeof err));
        ASSERT_EQ(job.expires_at, 87400);
    } TEST_END
    return failures;
}

static int endorse_problem_cases(void)
{
    struct zcl_contrib_proposal prop;
    struct zcl_contrib_job job;
    char err[64];
    int failures = 0;
    TEST_CASE("contrib propose endorsement of a problem") {
        prop_fill(&prop, ZCL_CPROP_PROBLEM);
        strcpy(prop.proposal_id, "prob.docs-links.7");
        strcpy(prop.area, "docs-claims");
        strcpy(prop.difficulty, "S");
        strcpy(prop.owned_paths[0], "docs/README.md");
        strcpy(prop.verify_group, "docs_links");
        memset(&job, 0, sizeof job);
        err[0] = '\0';
        ASSERT(zcl_contrib_proposal_endorse(&prop, CP_H40, 1767001000, 900,
                                            &job, err, sizeof err));
        ASSERT_STR_EQ(job.reserved_for, "");
        ASSERT_EQ(job.lease_ttl_s, 3600);
        ASSERT_EQ(job.expires_at, 1767001900);
        ASSERT_STR_EQ(job.card_id, "prob-docs-links-7");
        ASSERT_EQ(job.area, ZCL_CONTRIB_AREA_DOCS_CLAIMS);
        ASSERT_EQ(job.difficulty, ZCL_CONTRIB_DIFF_S);
    } TEST_END
    return failures;
}

static int endorse_roundtrip_cases(void)
{
    struct zcl_contrib_proposal prop;
    struct zcl_contrib_job job;
    struct zcl_contrib_job back;
    struct json_value root;
    char buf[4096];
    char err[64];
    size_t n;
    int failures = 0;
    TEST_CASE("contrib propose endorsed job card round trips") {
        prop_fill(&prop, ZCL_CPROP_OFFER);
        ASSERT(zcl_contrib_proposal_endorse(&prop, CP_H40, 1767001000, 3600,
                                            &job, err, sizeof err));
        json_init(&root);
        ASSERT(zcl_contrib_job_to_json(&job, &root));
        n = json_write(&root, buf, sizeof buf);
        json_free(&root);
        ASSERT(n > 0);
        ASSERT(n < sizeof buf);
        memset(&back, 0, sizeof back);
        ASSERT(json_read(&root, buf, n));
        ASSERT(zcl_contrib_job_parse(&root, &back, err, sizeof err));
        json_free(&root);
        ASSERT(memcmp(&job, &back, sizeof job) == 0);
    } TEST_END
    return failures;
}

struct endorse_bad {
    const char *base;
    int64_t now;
    int64_t ttl;
    const char *area; /* NULL keeps the valid area */
    const char *id;   /* NULL keeps the valid proposal id */
    const char *why;
};

static const struct endorse_bad k_endorse_bad[] = {
    { "short", 1000, 0, NULL, NULL, "bad_base_commit" },
    { CP_H40 "0", 1000, 0, NULL, NULL, "bad_base_commit" },
    { "0123456789ABCDEF0123456789ABCDEF01234567", 1000, 0, NULL, NULL,
      "bad_base_commit" },
    { NULL, 1000, 0, NULL, NULL, "bad_base_commit" },
    { CP_H40, 0, 0, NULL, NULL, "bad_now" },
    { CP_H40, -1, 0, NULL, NULL, "bad_now" },
    { CP_H40, 1000, 299, NULL, NULL, "bad_ttl" },
    { CP_H40, 1000, 86401, NULL, NULL, "bad_ttl" },
    { CP_H40, 1000, -1, NULL, NULL, "bad_ttl" },
    { CP_H40, INT64_MAX, 0, NULL, NULL, "bad_expires" },
    { CP_H40, 1000, 0, NULL, "ab", "bad_card_id" },
    { CP_H40, 1000, 0, "bogus-area", NULL, "bad_area" }
};

static int job_is_zero(const struct zcl_contrib_job *job)
{
    struct zcl_contrib_job zero;
    memset(&zero, 0, sizeof zero);
    return memcmp(job, &zero, sizeof zero) == 0;
}

static int endorse_bad_case(const struct endorse_bad *c)
{
    struct zcl_contrib_proposal prop;
    struct zcl_contrib_job job;
    char err[64] = "";
    prop_fill(&prop, ZCL_CPROP_OFFER);
    if (c->area) strcpy(prop.area, c->area);
    if (c->id) strcpy(prop.proposal_id, c->id);
    memset(&job, 0xAA, sizeof job);
    if (zcl_contrib_proposal_endorse(&prop, c->base, c->now, c->ttl, &job,
                                     err, sizeof err))
        return 1;
    if (strcmp(err, c->why) != 0) return 2;
    if (!job_is_zero(&job)) return 3;
    return 0;
}

static int endorse_reject_cases(void)
{
    struct zcl_contrib_proposal prop;
    struct zcl_contrib_job job;
    char err[64];
    size_t i;
    int failures = 0;
    TEST_CASE("contrib propose endorsement rejections") {
        for (i = 0; i < CP_N(k_endorse_bad); i++)
            ASSERT_EQ(endorse_bad_case(&k_endorse_bad[i]), 0);
        prop_fill(&prop, ZCL_CPROP_OFFER);
        ASSERT(!zcl_contrib_proposal_endorse(NULL, CP_H40, 1000, 0, &job,
                                             err, sizeof err));
        ASSERT_STR_EQ(err, "bad_args");
        ASSERT(!zcl_contrib_proposal_endorse(&prop, CP_H40, 1000, 0, NULL,
                                             err, sizeof err));
        ASSERT_STR_EQ(err, "bad_args");
    } TEST_END
    return failures;
}

static int format_fail_cases(void)
{
    struct zcl_contrib_proposal p;
    char text[1024];
    char exact[1024];
    char small[64];
    size_t n;
    int failures = 0;
    TEST_CASE("contrib propose format fails closed") {
        prop_fill(&p, ZCL_CPROP_OFFER);
        n = zcl_contrib_proposal_format(&p, text, sizeof text);
        ASSERT(n > 0);
        ASSERT_EQ(zcl_contrib_proposal_format(&p, small, n), 0);
        ASSERT_EQ(small[0], '\0');
        ASSERT_EQ(zcl_contrib_proposal_format(&p, exact, n + 1), n);
        ASSERT_EQ(exact[n], '\0');
        ASSERT_EQ(zcl_contrib_proposal_format(&p, NULL, 16), 0);
        /* cap 0 cannot even place the NUL: the buffer stays untouched. */
        ASSERT_EQ(zcl_contrib_proposal_format(&p, exact, 0), 0);
        ASSERT_EQ(zcl_contrib_proposal_format(NULL, exact, sizeof exact), 0);
        ASSERT_EQ(exact[0], '\0');
        strcpy(p.area, "bogus-area");
        ASSERT_EQ(zcl_contrib_proposal_format(&p, exact, sizeof exact), 0);
        ASSERT_EQ(exact[0], '\0');
    } TEST_END
    return failures;
}

int test_contrib_propose(void)
{
    extern int contrib_propose_cmd_cases(void);
    return roundtrip_cases() + path_reject_cases() +
           identity_reject_cases() + envelope_reject_cases() +
           validate_reject_cases() + endorse_offer_cases() +
           endorse_problem_cases() + endorse_roundtrip_cases() +
           endorse_reject_cases() + format_fail_cases() + contrib_propose_cmd_cases();
}

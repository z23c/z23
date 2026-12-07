/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: policy match and deterministic winner proofs for volunteer jobs. */
#include "command/native_contrib_schema.h"
#include "contrib_schema_fixture.h"
#include "json/json.h"
#include "sha3/sha3.h"

static int g_fail;

static int load_job(struct zcl_contrib_job *j, const char *raw)
{
    struct json_value v;
    char err[80];
    int ok;
    json_init(&v);
    ok = json_read(&v, raw, strlen(raw)) &&
         zcl_contrib_job_parse(&v, j, err, sizeof err);
    json_free(&v);
    return ok;
}

static int load_policy(struct zcl_contrib_worker_policy *p, const char *raw)
{
    struct json_value v;
    char err[80];
    int ok;
    json_init(&v);
    ok = json_read(&v, raw, strlen(raw)) &&
         zcl_contrib_worker_policy_parse(&v, p, err, sizeof err);
    json_free(&v);
    return ok;
}

static void set_path(struct zcl_contrib_job *j, const char *path)
{
    memset(j->owned_paths, 0, sizeof j->owned_paths);
    j->owned_path_count = 1;
    put_str(j->owned_paths[0], sizeof j->owned_paths[0], path);
}

static void match_one(const struct zcl_contrib_worker_policy *p,
                      const struct zcl_contrib_job *job, const char *who,
                      const char *label, const char *why, int ok)
{
    char reason[80];
    int got = zcl_contrib_policy_matches_job(p, who, job, reason, sizeof reason);
    CK(label, got == ok && strcmp(reason, why) == 0);
}

static void policy_cases(void)
{
    struct zcl_contrib_worker_policy pol;
    struct zcl_contrib_job job;
    char praw[1600];
    char jraw[1600];
    int n = policy_raw(praw, sizeof praw, "\"" H64A "\"",
                       "\"crypto-tests\",\"docs-claims\"",
                       "\"tools/command/**\",\"docs/**\"",
                       "\"tools/command/native_dev_land.c\"",
                       "patch-only-offload", 2, 5000, "false");
    int m = job_raw(jraw, sizeof jraw, "crypto-tests", "M", H40, PATH_OK,
                    "true", 900, 3, 1000, "");
    if (n < 1 || (size_t)n >= sizeof praw || m < 1 || (size_t)m >= sizeof jraw ||
        !load_policy(&pol, praw) || !load_job(&job, jraw)) {
        CK("policy case load", 0);
        return;
    }
    match_one(&pol, &job, H64A, "admitted", "", 1);
    job.area = ZCL_CONTRIB_AREA_REST_API;
    match_one(&pol, &job, H64B, "unpinned first", "unpinned_maintainer", 0);
    match_one(&pol, &job, H64A, "area", "area_not_allowed", 0);
    job.area = ZCL_CONTRIB_AREA_DOCS_CLAIMS;
    match_one(&pol, &job, H64A, "docs area", "", 1);
    job.area = ZCL_CONTRIB_AREA_CRYPTO_TESTS;
    job.offload_ok = false;
    job.est_tokens = 9000;
    match_one(&pol, &job, H64A, "offload first", "offload_not_allowed", 0);
    job.offload_ok = true;
    match_one(&pol, &job, H64A, "tokens", "token_budget_exceeded", 0);
    job.est_tokens = 5000;
    match_one(&pol, &job, H64A, "token equal", "", 1);
    job.est_tokens = 1000;
    set_path(&job, "tools/command/native_dev_land.c");
    match_one(&pol, &job, H64A, "denied", "path_denied", 0);
    set_path(&job, "apps/main.c");
    match_one(&pol, &job, H64A, "outside", "path_not_allowed", 0);
    set_path(&job, "docs/README.md");
    match_one(&pol, &job, H64A, "docs child", "", 1);
    set_path(&job, "docs");
    match_one(&pol, &job, H64A, "docs prefix", "", 1);
    set_path(&job, "tools/command");
    match_one(&pol, &job, H64A, "command prefix", "", 1);
    set_path(&job, "tools/command2/x.c");
    match_one(&pol, &job, H64A, "prefix boundary", "path_not_allowed", 0);
    set_path(&job, "core/foo.c");
    match_one(&pol, &job, H64A, "core denied", "path_denied", 0);
    set_path(&job, "engine/reducer/bar.c");
    match_one(&pol, &job, H64A, "reducer denied", "path_denied", 0);
    set_path(&job, "contexts/wallet/baz.c");
    match_one(&pol, &job, H64A, "wallet denied", "path_denied", 0);
    set_path(&job, "../escape.c");
    match_one(&pol, &job, H64A, "dotdot denied", "path_denied", 0);
    set_path(&job, "/abs/path.c");
    match_one(&pol, &job, H64A, "abs denied", "path_denied", 0);
    job.owned_path_count = 0;
    match_one(&pol, &job, H64A, "no paths", "path_not_allowed", 0);
    set_path(&job, PATH_OK);
    pol.execution_mode = ZCL_CONTRIB_EXEC_FULL_LOCAL;
    job.offload_ok = false;
    match_one(&pol, &job, H64A, "local offload", "", 1);
    pol.max_est_tokens_per_job = 0;
    job.est_tokens = 500000;
    job.offload_ok = true;
    match_one(&pol, &job, H64A, "open token cap", "", 1);
}

static void job_init(struct zcl_contrib_job *j, const char *reserved)
{
    memset(j, 0, sizeof *j);
    put_str(j->card_id, sizeof j->card_id, "card-1");
    j->area = ZCL_CONTRIB_AREA_CRYPTO_TESTS;
    j->difficulty = ZCL_CONTRIB_DIFF_S;
    put_str(j->base_commit, sizeof j->base_commit, H40);
    put_str(j->owned_paths[0], sizeof j->owned_paths[0], PATH_OK);
    j->owned_path_count = 1;
    put_str(j->test_group, sizeof j->test_group, "schema_round");
    j->offload_ok = true;
    j->lease_ttl_s = 900;
    j->max_attempts = 3;
    j->est_tokens = 100;
    if (reserved[0])
        put_str(j->reserved_for, sizeof j->reserved_for, reserved);
    put_str(j->summary, sizeof j->summary, "sum");
    j->expires_at = 1;
}

static void cand_init(struct zcl_contrib_claim_candidate *c, const char *pub,
                      int64_t created, int seq, const char *progress,
                      int active, int cap)
{
    memset(c, 0, sizeof *c);
    put_str(c->claim.card_id, sizeof c->claim.card_id, "card-1");
    put_str(c->claim.need_post_id, sizeof c->claim.need_post_id, H64N);
    c->claim.claim_seq = seq;
    put_str(c->claim.base_commit, sizeof c->claim.base_commit, H40);
    c->claim.execution_mode = ZCL_CONTRIB_EXEC_FULL_LOCAL;
    put_str(c->claim.agent_family, sizeof c->claim.agent_family, "grok-4.7");
    put_str(c->claim.grant_sha256, sizeof c->claim.grant_sha256, H64G);
    if (progress[0])
        put_str(c->claim.progress_diff_sha256,
                sizeof c->claim.progress_diff_sha256, progress);
    c->claim.lease_until = 9000;
    put_str(c->claimant_pubkey_hex, sizeof c->claimant_pubkey_hex, pub);
    c->claim_created_at = created;
    c->active_leases_for_key = active;
    c->max_leases_for_key = cap;
}

static int pick(const struct zcl_contrib_job *job,
                const struct zcl_contrib_claim_candidate *cs, size_t n,
                int64_t now)
{
    return zcl_contrib_select_winner(job, H64N, 1000, now, cs, n);
}

static int hash_before(const char *a, const char *b)
{
    unsigned char buf[129];
    unsigned char ha[32];
    unsigned char hb[32];
    memcpy(buf, H64N, 64);
    buf[64] = ':';
    memcpy(buf + 65, a, 64);
    zcl_sha3_256(buf, 129, ha);
    memcpy(buf + 65, b, 64);
    zcl_sha3_256(buf, 129, hb);
    return memcmp(ha, hb, 32) < 0;
}

static void winner_is_min(const char *win)
{
    const char *pubs[3] = { H64A, H64B, H64C };
    int i;
    for (i = 0; i < 3; i++) {
        if (strcmp(pubs[i], win) == 0)
            continue;
        CK("argmin", hash_before(win, pubs[i]));
    }
}

static void winner_perm(void)
{
    static const int order[6][3] = {
        {0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}
    };
    const char *pubs[3] = { H64A, H64B, H64C };
    struct zcl_contrib_job job;
    struct zcl_contrib_claim_candidate cs[4];
    char win[65];
    int i;
    job_init(&job, "");
    win[0] = '\0';
    for (i = 0; i < 6; i++) {
        int k;
        int w;
        for (k = 0; k < 3; k++)
            cand_init(&cs[k], pubs[order[i][k]], 1000 + k, 1, "", 0, 2);
        cand_init(&cs[3], H64A, 1030, 1, "", 0, 2);
        w = pick(&job, cs, 4, 1045);
        if (w < 0 || w > 2) {
            CK("perm index", 0);
            continue;
        }
        CK("perm epoch", cs[w].claim_created_at < 1015);
        if (win[0] == '\0')
            put_str(win, sizeof win, cs[w].claimant_pubkey_hex);
        else
            CK("perm stable", strcmp(win, cs[w].claimant_pubkey_hex) == 0);
    }
    CK("perm found", win[0] != '\0');
    winner_is_min(win);
}

static void winner_rules(void)
{
    struct zcl_contrib_job job;
    struct zcl_contrib_claim_candidate cs[3];
    int w;
    job_init(&job, "");
    cand_init(&cs[0], H64A, 1000, 1, "", 0, 2);
    w = pick(&job, cs, 1, 1014);
    CK("unsettled", w < 0);
    w = pick(&job, cs, 1, 1015);
    CK("settled", w == 0);
    cand_init(&cs[0], H64A, 999, 1, "", 0, 2);
    CK("backdated", pick(&job, cs, 1, 1045) < 0);
    cand_init(&cs[0], H64A, 999, 1, "", 0, 2);
    cand_init(&cs[1], H64B, 1000, 1, "", 0, 2);
    CK("backdated skipped", pick(&job, cs, 2, 1045) == 1);
    cand_init(&cs[0], H64A, 1056, 1, "", 0, 2);
    CK("future skew", pick(&job, cs, 1, 1045) < 0);
    cand_init(&cs[0], H64A, 1000, 1, "", 2, 2);
    CK("lease cap", pick(&job, cs, 1, 1045) < 0);
    cand_init(&cs[0], H64A, 1000, 1, "", 1, 2);
    cs[0].claim.lease_until = 1045;
    CK("lease expired", pick(&job, cs, 1, 1045) < 0);
    cand_init(&cs[0], H64A, 1000, 2, "", 0, 2);
    CK("seq2 empty", pick(&job, cs, 1, 1045) < 0);
    cand_init(&cs[0], H64A, 1000, 2, H64P, 0, 2);
    CK("seq2 progress", pick(&job, cs, 1, 1045) == 0);
    cand_init(&cs[0], H64A, 1000, 1, "", 0, 2);
    put_str(cs[0].claim.card_id, sizeof cs[0].claim.card_id, "other-card");
    CK("wrong card", pick(&job, cs, 1, 1045) < 0);
    cand_init(&cs[0], H64A, 1000, 1, "", 0, 2);
    put_str(cs[0].claim.base_commit, sizeof cs[0].claim.base_commit, H40L);
    CK("wrong base", pick(&job, cs, 1, 1045) < 0);
    cand_init(&cs[0], H64A, 1000, 1, "", 0, 2);
    put_str(cs[0].claim.need_post_id, sizeof cs[0].claim.need_post_id, H64B);
    CK("wrong need", pick(&job, cs, 1, 1045) < 0);
    job_init(&job, H64B);
    cand_init(&cs[0], H64A, 1000, 1, "", 0, 2);
    cand_init(&cs[1], H64C, 1001, 1, "", 0, 2);
    cand_init(&cs[2], H64B, 1002, 1, "", 0, 2);
    CK("reserved early", pick(&job, cs, 3, 1005) == 2);
    cand_init(&cs[0], H64B, 1000, 1, "", 0, 2);
    cand_init(&cs[1], H64A, 1001, 1, "", 0, 2);
    CK("reserved first slot", pick(&job, cs, 2, 1005) == 0);
    cand_init(&cs[0], H64B, 1900, 1, "", 0, 2);
    CK("reserve window edge", pick(&job, cs, 1, 1900) < 0);
    cand_init(&cs[0], H64B, 1899, 1, "", 0, 2);
    CK("reserve inside window", pick(&job, cs, 1, 1899) == 0);
}

int contrib_schema_cases(void)
{
    g_fail = 0;
    policy_cases();
    winner_perm();
    winner_rules();
    return g_fail;
}

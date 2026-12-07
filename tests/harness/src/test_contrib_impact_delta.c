/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove the impact-delta lexer, token floor, review window,
 * and multi-party profile reduction. */
#include "test/test_core.h"
#include "command/native_contrib_impact_delta.h"

#include <string.h>

struct t_keys {
    char p[65];
    char a[65];
    char v0[65];
    char v1[65];
    char r[65];
};

static void t_parties(struct t_keys *k)
{
    size_t i;
    for (i = 0; i < 64; i++) {
        k->p[i] = '1';
        k->a[i] = '2';
        k->v0[i] = '3';
        k->v1[i] = '4';
        k->r[i] = '5';
    }
    k->p[64] = '\0';
    k->a[64] = '\0';
    k->v0[64] = '\0';
    k->v1[64] = '\0';
    k->r[64] = '\0';
}

static void t_blank(struct zcl_contrib_impact_delta_v1 *d, size_t i,
                    const char *author)
{
    size_t k;
    int64_t day;
    memset(d, 0, sizeof *d);
    for (k = 0; k < 64; k++)
        d->verdict_id[k] = 'a';
    d->verdict_id[62] = "0123456789abcdef"[(i >> 4) & 15u];
    d->verdict_id[63] = "0123456789abcdef"[i & 15u];
    for (k = 0; k < 40; k++)
        d->landed_commit_oid[k] = 'b';
    memcpy(d->mission_id, "windows-exe", 12);
    day = 19000 + (int64_t)(i % 3u);
    d->landed_at_unix = day * 86400 + 50;
    memcpy(d->author_pubkey, author, 65);
    d->attempt_number = (uint8_t)(i >= 10u ? 2 : 1);
    d->c_lex_changed = 1;
}

static void t_rich(struct zcl_contrib_impact_delta_v1 *d, const struct t_keys *k)
{
    memcpy(d->proposer_pubkey, k->p, 65);
    memcpy(d->verifier_pubkeys[0], k->v0, 65);
    memcpy(d->verifier_pubkeys[1], k->v1, 65);
    memcpy(d->reviewer_pubkey, k->r, 65);
    d->win32_cards_cleared = 14;
    d->assertions_added = 40;
    d->warnings_eliminated = 6;
    d->binary_bytes_delta = -4096;
    d->sync_ms_delta = -250;
    d->ci_seconds_saved_est = 90;
    d->attempt_number = 1;
    d->reported_tokens = 5000;
    d->base_impact_pts = 100;
    d->review_defect_confirmed = 1;
    d->c_lex_changed = 1;
}

/* 14 authored windows-exe slices, index 0 carrying the scored land.
 * Optional trailing copy keeps the same verdict_id and must not count. */
static int t_load(struct zcl_contrib_impact_delta_v1 *ds, struct t_keys *k,
                  size_t *n, int dup)
{
    size_t i;
    t_parties(k);
    for (i = 0; i < 14; i++) {
        t_blank(&ds[i], i, k->a);
        if (i == 0)
            t_rich(&ds[i], k);
        if (!zcl_contrib_delta_finalize(&ds[i]))
            return 0;
    }
    if (dup) {
        ds[14] = ds[0];
        ds[14].win32_cards_cleared = 999;
        ds[14].assertions_added = 999;
        ds[14].weighted_impact_pts = 999;
        *n = 15;
        return 1;
    }
    *n = 14;
    return 1;
}

static int t_lex_eq(const char *a, const char *b)
{
    char ha[65];
    char hb[65];
    if (!zcl_c23_lex_fingerprint_sha3(a, strlen(a), ha))
        return 0;
    if (!zcl_c23_lex_fingerprint_sha3(b, strlen(b), hb))
        return 0;
    return strcmp(ha, hb) == 0;
}

static int t_lex_ws(void)
{
    int failures = 0;
    TEST_CASE("c lex ignores comments and whitespace") {
        ASSERT(t_lex_eq("int x;", "int  x;"));
        ASSERT(t_lex_eq("int x;", "int\tx;"));
        ASSERT(t_lex_eq("int x;", "int\nx;"));
        ASSERT(t_lex_eq("int x;", "int /* c */ x;"));
        ASSERT(t_lex_eq("int x;", "int // c\n x;"));
        ASSERT(t_lex_eq("int x;", "int/*c*/x;"));
        ASSERT(t_lex_eq("a/*c*/b", "a b"));
        ASSERT(t_lex_eq("/* only */", " \n\t"));
    } TEST_END
    return failures;
}

static int t_lex_diff(void)
{
    int failures = 0;
    TEST_CASE("c lex changes on identifier operator and string") {
        ASSERT(!t_lex_eq("foo", "bar"));
        ASSERT(!t_lex_eq("a+b", "a-b"));
        ASSERT(!t_lex_eq("\"ab\"", "\"a b\""));
        ASSERT(!t_lex_eq("\"a  b\"", "\"a b\""));
        ASSERT(!t_lex_eq("a/*c*/b", "ab"));
        ASSERT(!t_lex_eq("\"/*x*/\"", "/*x*/"));
    } TEST_END
    return failures;
}

static int t_lex_edge(void)
{
    int failures = 0;
    char ha[65];
    char hb[65];
    TEST_CASE("c lex rejects an open literal and hashes empty input") {
        ASSERT(!zcl_c23_lex_fingerprint_sha3("\"abc", 4, ha));
        ASSERT(!zcl_c23_lex_fingerprint_sha3("/*", 2, ha));
        ASSERT(!zcl_c23_lex_fingerprint_sha3(NULL, 1, ha));
        ASSERT(zcl_c23_lex_fingerprint_sha3(NULL, 0, ha));
        ASSERT(zcl_c23_lex_fingerprint_sha3("", 0, hb));
        ASSERT_STR_EQ(ha, hb);
    } TEST_END
    return failures;
}

static int t_floor(void)
{
    int failures = 0;
    TEST_CASE("physical token floor clamps a fake report") {
        ASSERT_EQ(zcl_contrib_effective_tokens(1u, 30u, 10u, 1), 1530u);
        ASSERT_EQ(zcl_contrib_effective_tokens(1u, 30u, 10u, 0), 1530u);
        ASSERT_EQ(zcl_contrib_effective_tokens(1u, 30u, 10u, 2), 3030u);
        ASSERT_EQ(zcl_contrib_effective_tokens(9000u, 30u, 10u, 1), 9000u);
        ASSERT_EQ(zcl_contrib_effective_tokens(1u, 0u, 0xffffffffu, 1),
                  0xffffffffu);
    } TEST_END
    return failures;
}

static int t_min(struct zcl_contrib_impact_delta_v1 *d, uint8_t lex,
                 uint8_t doc, uint32_t base)
{
    struct t_keys k;
    size_t i;
    memset(d, 0, sizeof *d);
    t_parties(&k);
    for (i = 0; i < 64; i++)
        d->verdict_id[i] = 'd';
    for (i = 0; i < 40; i++)
        d->landed_commit_oid[i] = 'e';
    memcpy(d->mission_id, "fortress-node", 14);
    d->landed_at_unix = 1700000000;
    memcpy(d->author_pubkey, k.a, 65);
    d->attempt_number = 1;
    d->c_lex_changed = lex;
    d->is_doc_card = doc;
    d->base_impact_pts = base;
    return zcl_contrib_delta_finalize(d) ? 1 : 0;
}

static int t_weight(void)
{
    int failures = 0;
    struct zcl_contrib_impact_delta_v1 d;
    char h0[65];
    char h1[65];
    const char *before = "int x;";
    const char *after = "int   /* n */\tx;";
    TEST_CASE("comment-only c diff scores zero and a doc card keeps points") {
        ASSERT(zcl_c23_lex_fingerprint_sha3(before, strlen(before), h0));
        ASSERT(zcl_c23_lex_fingerprint_sha3(after, strlen(after), h1));
        ASSERT_STR_EQ(h0, h1);
        ASSERT(t_min(&d, 0, 0, 40u));
        ASSERT_EQ(d.weighted_impact_pts, 0u);
        ASSERT(t_min(&d, 0, 1, 40u));
        ASSERT_EQ(d.weighted_impact_pts, 40u);
        ASSERT(t_min(&d, 1, 0, 40u));
        ASSERT_EQ(d.weighted_impact_pts, 40u);
    } TEST_END
    return failures;
}

static int t_defect(void)
{
    int failures = 0;
    TEST_CASE("review defect window is plus or minus 8 lines inclusive") {
        ASSERT(zcl_contrib_review_defect_confirmed(100, 100, 92, 92));
        ASSERT(!zcl_contrib_review_defect_confirmed(100, 100, 91, 91));
        ASSERT(zcl_contrib_review_defect_confirmed(100, 100, 108, 108));
        ASSERT(!zcl_contrib_review_defect_confirmed(100, 100, 109, 109));
        ASSERT(!zcl_contrib_review_defect_confirmed(5, 4, 5, 5));
        ASSERT(!zcl_contrib_review_defect_confirmed(10, 10, 0, 1));
    } TEST_END
    return failures;
}

static int t_sybil(void)
{
    int failures = 0;
    struct zcl_contrib_impact_delta_v1 d;
    struct t_keys k;
    TEST_CASE("finalize rejects self-review and colliding verifiers") {
        t_parties(&k);
        ASSERT(t_min(&d, 1, 0, 10u));
        memcpy(d.reviewer_pubkey, d.author_pubkey, 65);
        ASSERT(!zcl_contrib_delta_finalize(&d));
        ASSERT(t_min(&d, 1, 0, 10u));
        memcpy(d.verifier_pubkeys[0], k.v0, 65);
        memcpy(d.verifier_pubkeys[1], k.v0, 65);
        ASSERT(!zcl_contrib_delta_finalize(&d));
        ASSERT(t_min(&d, 1, 0, 10u));
        memcpy(d.verifier_pubkeys[0], d.author_pubkey, 65);
        ASSERT(!zcl_contrib_delta_finalize(&d));
        ASSERT(t_min(&d, 1, 0, 10u));
        memcpy(d.verifier_pubkeys[1], d.author_pubkey, 65);
        ASSERT(!zcl_contrib_delta_finalize(&d));
        ASSERT(t_min(&d, 1, 0, 10u));
        d.landed_commit_oid[0] = 'E';
        ASSERT(!zcl_contrib_delta_finalize(&d));
    } TEST_END
    return failures;
}

static void t_catalog(const char **ids, uint32_t *totals)
{
    ids[0] = "windows-exe";
    ids[1] = "fresh-sync-2x";
    ids[2] = "fortress-node";
    totals[0] = 120;
    totals[1] = 40;
    totals[2] = 10;
}

static int t_roles(void)
{
    int failures = 0;
    struct zcl_contrib_impact_delta_v1 ds[16];
    struct zcl_contrib_profile_v3 p;
    struct t_keys k;
    const char *ids[3];
    uint32_t totals[3];
    size_t n = 0;
    int64_t now = 19002 * 86400 + 10;
    t_catalog(ids, totals);
    TEST_CASE("roles split 20 60 5 5 10 and author keeps physicals") {
        ASSERT(t_load(ds, &k, &n, 1));
        ASSERT(zcl_contrib_profile_v3_reduce(ds, n, k.a, ids, totals, 3, now, &p));
        ASSERT_EQ(p.landed_slices, 14u);
        ASSERT_EQ(p.first_try_slices, 10u);
        ASSERT_EQ(p.first_try_land_bps, 7142u);
        ASSERT_EQ(p.total_weighted_impact_pts, 60ull);
        ASSERT_EQ(p.proposals_landed, 0u);
        ASSERT_EQ(p.win32_cards_cleared, 14u);
        ASSERT_EQ(p.assertions_added, (int64_t)40);
        ASSERT_EQ(p.warnings_eliminated, 6u);
        ASSERT_EQ(p.binary_bytes_delta, (int64_t)-4096);
        ASSERT_EQ(p.sync_ms_delta, (int64_t)-250);
        ASSERT_EQ(p.ci_seconds_saved_est, 90ull);
        ASSERT_EQ(p.total_effective_tokens, 30500ull);
        ASSERT_EQ(p.impact_per_10k_tokens, 19u);
        ASSERT_EQ(p.mission_count, (size_t)3);
        ASSERT_EQ(p.missions[0].cleared_by_volunteer, 14u);
        ASSERT_EQ(p.missions[0].mission_total_cards, 120u);
        ASSERT_EQ(p.missions[0].mission_pct_bps, 1166u);
        ASSERT_EQ(p.missions[1].mission_pct_bps, 0u);
        ASSERT_EQ(p.active_streak_days, 3u);
        ASSERT(zcl_contrib_profile_v3_reduce(ds, n, k.a, ids, totals, 3,
                                             19003 * 86400, &p));
        ASSERT_EQ(p.active_streak_days, 3u);
        ASSERT(zcl_contrib_profile_v3_reduce(ds, n, k.a, ids, totals, 3,
                                             19004 * 86400, &p));
        ASSERT_EQ(p.active_streak_days, 0u);
        ASSERT(zcl_contrib_profile_v3_reduce(ds, n, k.p, ids, totals, 3, now, &p));
        ASSERT_EQ(p.total_weighted_impact_pts, 20ull);
        ASSERT_EQ(p.proposals_landed, 1u);
        ASSERT_EQ(p.landed_slices, 0u);
        ASSERT_EQ(p.win32_cards_cleared, 0u);
        ASSERT(zcl_contrib_profile_v3_reduce(ds, n, k.v0, ids, totals, 3, now, &p));
        ASSERT_EQ(p.total_weighted_impact_pts, 5ull);
        ASSERT_EQ(p.patches_verified_cpu, 1u);
        ASSERT(zcl_contrib_profile_v3_reduce(ds, n, k.v1, ids, totals, 3, now, &p));
        ASSERT_EQ(p.total_weighted_impact_pts, 5ull);
        ASSERT_EQ(p.patches_verified_cpu, 1u);
        ASSERT(zcl_contrib_profile_v3_reduce(ds, n, k.r, ids, totals, 3, now, &p));
        ASSERT_EQ(p.total_weighted_impact_pts, 10ull);
        ASSERT_EQ(p.reviews_landed, 1u);
        ASSERT_EQ(p.defects_caught_in_review, 1u);
        ASSERT_EQ(p.landed_slices, 0u);
    } TEST_END
    return failures;
}

static int t_gap(void)
{
    int failures = 0;
    struct zcl_contrib_impact_delta_v1 ds[2];
    struct zcl_contrib_profile_v3 p;
    struct t_keys k;
    const char *ids[1];
    uint32_t totals[1];
    TEST_CASE("a missing UTC day breaks the streak") {
        t_parties(&k);
        t_blank(&ds[0], 0, k.a);
        t_blank(&ds[1], 2, k.a);
        ASSERT(zcl_contrib_delta_finalize(&ds[0]));
        ASSERT(zcl_contrib_delta_finalize(&ds[1]));
        ids[0] = "windows-exe";
        totals[0] = 120;
        ASSERT(zcl_contrib_profile_v3_reduce(ds, 2, k.a, ids, totals, 1,
                                             19002 * 86400, &p));
        ASSERT_EQ(p.active_streak_days, 1u);
        ASSERT_EQ(p.landed_slices, 2u);
    } TEST_END
    return failures;
}

static int t_combined(void)
{
    int failures = 0;
    struct zcl_contrib_impact_delta_v1 d;
    struct zcl_contrib_profile_v3 p;
    struct t_keys k;
    const char *ids[1];
    uint32_t totals[1];
    TEST_CASE("proposer who is the author collects 80 points") {
        ASSERT(t_min(&d, 1, 0, 100u));
        t_parties(&k);
        memcpy(d.proposer_pubkey, k.a, 65);
        d.base_impact_pts = 100;
        d.c_lex_changed = 1;
        ASSERT(zcl_contrib_delta_finalize(&d));
        ids[0] = "fortress-node";
        totals[0] = 8;
        ASSERT(zcl_contrib_profile_v3_reduce(&d, 1, k.a, ids, totals, 1,
                                             1700000000, &p));
        ASSERT_EQ(p.total_weighted_impact_pts, 80ull);
        ASSERT_EQ(p.landed_slices, 1u);
        ASSERT_EQ(p.proposals_landed, 1u);
        ASSERT_EQ(p.first_try_land_bps, 10000u);
    } TEST_END
    return failures;
}

int test_contrib_impact_delta(void)
{
    int failures = 0;
    failures += t_lex_ws();
    failures += t_lex_diff();
    failures += t_lex_edge();
    failures += t_floor();
    failures += t_weight();
    failures += t_defect();
    failures += t_sybil();
    failures += t_roles();
    failures += t_gap();
    failures += t_combined();
    return failures;
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Reward enqueue, planning, cap, replay, command and accounting regressions. */

#include "test/test_core.h"

#include "command/native_command.h"

#include "json/json.h"
#include "crypto/sha3.h"
#include "util/safe_alloc.h"
#include "vcs/package_reward.h"
#include "vcs/package_score.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define ZR_CHECK(name, expr) do {                                     \
    if (expr) { printf("  zcode_reward: %s... OK\n", (name)); }       \
    else { printf("  zcode_reward: %s... FAIL\n", (name)); failures++; } \
} while (0)

/* ── small fixtures (the test_zcode_score pattern) ──────────────────── */
static void zr_hex_enc(const uint8_t *in, size_t len, char *out)
{
    static const char hexd[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[2 * i]     = hexd[(in[i] >> 4) & 0xf];
        out[2 * i + 1] = hexd[in[i] & 0xf];
    }
    out[2 * len] = '\0';
}
static bool zr_mkdir_p(const char *path)
{
    char buf[4400];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(buf))
        return false;
    memcpy(buf, path, len + 1);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST)
            return false;
        *p = '/';
    }
    return mkdir(buf, 0700) == 0 || errno == EEXIST;
}
static bool zr_rm_rf(const char *path)
{
    char normalized[768];
    struct stat st;
    /* A path that is already absent counts as removed. On POSIX hosts the
     * probe uses lstat on the normalized name, which does not follow the
     * final component. Where lstat is an alias of stat (Windows) that does
     * not hold, and this branch is not tested there. */
    if (test_cleanup_path(path, normalized) &&
        lstat(normalized, &st) != 0 && errno == ENOENT)
        return true;
    return test_rm_rf_recursive(path) == 0;
}

/* Deterministic byte-pattern fixtures. */
static void zr_root(uint8_t seed, uint8_t out[32])
{
    for (size_t i = 0; i < 32; i++)
        out[i] = (uint8_t)(seed + i);
    if (out[0] == 0)
        out[0] = 1; /* never all-zero */
}
static void zr_pub(uint8_t seed, uint8_t out[33])
{
    out[0] = 0x02;
    for (size_t i = 1; i < 33; i++)
        out[i] = (uint8_t)(seed + i);
}
static void zr_facts(uint8_t seed, uint8_t out[32])
{
    for (size_t i = 0; i < 32; i++)
        out[i] = (uint8_t)(0xf0 - seed - i);
    if (out[0] == 0)
        out[0] = 0xaa;
}

/* A scratch store path under test-tmp (one per test, pid-namespaced). */
static void zr_store(char *out, size_t out_size, const char *tag)
{
    snprintf(out, out_size, "test-tmp/zr_%s_%ld/zcode", tag,
             (long)getpid());
}

/* Enqueue an auto reward in one call. */
static enum vcs_reward_enqueue_error zr_auto(struct vcs_reward_ledger *l,
                                             uint8_t root_seed,
                                             uint8_t pub_seed,
                                             enum vcs_reward_category cat,
                                             uint32_t points,
                                             uint8_t facts_seed,
                                             uint8_t id_out[32])
{
    uint8_t root[32], pub[33], facts[32];
    zr_root(root_seed, root);
    zr_pub(pub_seed, pub);
    zr_facts(facts_seed, facts);
    return vcs_reward_enqueue_auto(l, root, pub, cat, points, facts,
                                   id_out);
}
static enum vcs_reward_enqueue_error zr_claim(struct vcs_reward_ledger *l,
                                              uint8_t root_seed,
                                              uint8_t pub_seed,
                                              enum vcs_reward_category cat,
                                              uint32_t points,
                                              uint8_t evidence_seed,
                                              uint8_t id_out[32])
{
    uint8_t root[32], pub[33], ev[32];
    zr_root(root_seed, root);
    zr_pub(pub_seed, pub);
    zr_facts(evidence_seed, ev);
    return vcs_reward_enqueue_claim(l, root, pub, cat, points, ev, id_out);
}

/* Plan + persist + commit in one call (returns the commit error). */
static enum vcs_reward_commit_error zr_settle(struct vcs_reward_ledger *l,
                                              int64_t day,
                                              uint8_t plan_id_out[32],
                                              struct vcs_reward_commit_result
                                                  *result_out)
{
    struct vcs_reward_plan plan;
    if (!vcs_reward_plan_build(l, day, &plan))
        return VCS_REWARD_COMMIT_IO;
    memcpy(plan_id_out, plan.plan_id, 32);
    enum vcs_reward_plan_persist_error perr =
        vcs_reward_plan_persist(l, &plan);
    vcs_reward_plan_free(&plan);
    if (perr != VCS_REWARD_PLAN_PERSIST_OK &&
        perr != VCS_REWARD_PLAN_PERSIST_DUPLICATE)
        return VCS_REWARD_COMMIT_IO;
    char detail[256];
    return vcs_reward_commit(l, plan_id_out, result_out, detail,
                             sizeof(detail));
}

/* ── 1. enqueue validation (record kinds, bands, evidence) ──────────── */

/* Queue checks: redelivery, category gates and the exact bands. */
static int zr_enq_queue(struct vcs_reward_ledger *l)
{
    int failures = 0;
    uint8_t id[32], id2[32];
    ZR_CHECK("enqueue: auto new-package 508",
             zr_auto(l, 1, 1, VCS_REWARD_CATEGORY_NEW_PACKAGE, 508, 1,
                     id) == VCS_REWARD_ENQUEUE_OK);
    ZR_CHECK("enqueue: redelivery is a duplicate with the same id",
             zr_auto(l, 1, 1, VCS_REWARD_CATEGORY_NEW_PACKAGE, 508, 1,
                     id2) == VCS_REWARD_ENQUEUE_DUPLICATE &&
             memcmp(id, id2, 32) == 0);
    ZR_CHECK("enqueue: auto with a manual category named",
             zr_auto(l, 2, 1, VCS_REWARD_CATEGORY_SECURITY_FIX, 1000, 2,
                     id) == VCS_REWARD_ENQUEUE_BAD_CATEGORY);
    ZR_CHECK("enqueue: claim with an automatic category named",
             zr_claim(l, 2, 1, VCS_REWARD_CATEGORY_NEW_PACKAGE, 500, 2,
                      id) == VCS_REWARD_ENQUEUE_BAD_CATEGORY);

    /* Bands are exact. */
    ZR_CHECK("enqueue: security-fix 499 below band",
             zr_claim(l, 3, 1, VCS_REWARD_CATEGORY_SECURITY_FIX, 499, 3,
                      id) == VCS_REWARD_ENQUEUE_BAND);
    ZR_CHECK("enqueue: security-fix 5001 above band",
             zr_claim(l, 3, 1, VCS_REWARD_CATEGORY_SECURITY_FIX, 5001, 3,
                      id) == VCS_REWARD_ENQUEUE_BAND);
    ZR_CHECK("enqueue: security-fix 500 and 5000 in band",
             zr_claim(l, 3, 1, VCS_REWARD_CATEGORY_SECURITY_FIX, 500, 3,
                      id) == VCS_REWARD_ENQUEUE_OK &&
             zr_claim(l, 4, 1, VCS_REWARD_CATEGORY_SECURITY_FIX, 5000, 4,
                      id) == VCS_REWARD_ENQUEUE_OK);
    ZR_CHECK("enqueue: bug-fix is exactly 250",
             zr_claim(l, 5, 1, VCS_REWARD_CATEGORY_BUG_FIX_REGRESSION, 249,
                      5, id) == VCS_REWARD_ENQUEUE_BAND &&
             zr_claim(l, 5, 1, VCS_REWARD_CATEGORY_BUG_FIX_REGRESSION, 250,
                      5, id) == VCS_REWARD_ENQUEUE_OK);
    ZR_CHECK("enqueue: review band 50..500",
             zr_claim(l, 6, 1, VCS_REWARD_CATEGORY_REVIEW, 49, 6,
                      id) == VCS_REWARD_ENQUEUE_BAND &&
             zr_claim(l, 6, 1, VCS_REWARD_CATEGORY_REVIEW, 501, 6,
                      id) == VCS_REWARD_ENQUEUE_BAND &&
             zr_claim(l, 6, 1, VCS_REWARD_CATEGORY_REVIEW, 50, 6,
                      id) == VCS_REWARD_ENQUEUE_OK);
    ZR_CHECK("enqueue: reproduction + maintenance are exactly 100",
             zr_claim(l, 7, 1, VCS_REWARD_CATEGORY_BUILD_REPRODUCTION, 101,
                      7, id) == VCS_REWARD_ENQUEUE_BAND &&
             zr_claim(l, 7, 1, VCS_REWARD_CATEGORY_BUILD_REPRODUCTION, 100,
                      7, id) == VCS_REWARD_ENQUEUE_OK &&
             zr_claim(l, 8, 1, VCS_REWARD_CATEGORY_MAINTENANCE_90_DAY, 100,
                      8, id) == VCS_REWARD_ENQUEUE_OK);
    return failures;
}

/* Evidence root, points and the claim duplicate. */
static int zr_enq_evidence(struct vcs_reward_ledger *l)
{
    int failures = 0;
    uint8_t id[32], id2[32];

    /* Evidence root and points. */
    {
        uint8_t root[32], pub[33], zero[32] = {0};
        zr_root(9, root);
        zr_pub(9, pub);
        ZR_CHECK("enqueue: claim without an evidence root rejected",
                 vcs_reward_enqueue_claim(
                     l, root, pub, VCS_REWARD_CATEGORY_SECURITY_FIX, 1000,
                     zero, id) == VCS_REWARD_ENQUEUE_EVIDENCE);
        uint8_t ev[32];
        zr_facts(9, ev);
        ZR_CHECK("enqueue: zero-point claim rejected",
                 vcs_reward_enqueue_claim(
                     l, root, pub, VCS_REWARD_CATEGORY_SECURITY_FIX, 0, ev,
                     id) == VCS_REWARD_ENQUEUE_ZERO_POINTS);
        ZR_CHECK("enqueue: zero-point auto rejected",
                 vcs_reward_enqueue_auto(
                     l, root, pub, VCS_REWARD_CATEGORY_PACKAGE_UPDATE, 0,
                     ev, id) == VCS_REWARD_ENQUEUE_ZERO_POINTS);
        ZR_CHECK("enqueue: auto over the per-release cap named",
                 vcs_reward_enqueue_auto(
                     l, root, pub, VCS_REWARD_CATEGORY_NEW_PACKAGE,
                     VCS_SCORE_MAX_TOTAL_PER_RELEASE + 1u, ev,
                     id) == VCS_REWARD_ENQUEUE_BAND);
        ZR_CHECK("enqueue: auto with a zero facts hash rejected",
                 vcs_reward_enqueue_auto(
                     l, root, pub, VCS_REWARD_CATEGORY_PACKAGE_UPDATE, 100,
                     zero, id) == VCS_REWARD_ENQUEUE_BAD_INPUT);
    }

    /* Claim facts hash binds category + points + evidence: the same
     * claim redelivered is the same entry id. */
    ZR_CHECK("enqueue: same claim redelivered is a duplicate",
             zr_claim(l, 3, 1, VCS_REWARD_CATEGORY_SECURITY_FIX, 500, 3,
                      id2) == VCS_REWARD_ENQUEUE_DUPLICATE);
    return failures;
}

/* Category strings and the band reflection of the scoring table. */
static int zr_enq_names(void)
{
    int failures = 0;

    /* Strings + band reflection (frozen names from the scoring table). */
    ZR_CHECK("enqueue: category strings are the scoring-table names",
             strcmp(vcs_reward_category_string(
                        VCS_REWARD_CATEGORY_BUG_FIX_REGRESSION),
                    "bug-fix-with-regression-test") == 0 &&
             strcmp(vcs_reward_category_string(
                        VCS_REWARD_CATEGORY_SECURITY_FIX),
                    "security-fix") == 0 &&
             strcmp(vcs_reward_category_string(VCS_REWARD_CATEGORY_REVIEW),
                    "independent-review") == 0 &&
             strcmp(vcs_reward_state_string(VCS_REWARD_STATE_PLANNED),
                    "planned") == 0 &&
             strcmp(vcs_reward_kind_string(VCS_REWARD_KIND_CLAIM),
                    "claim") == 0);
    {
        uint32_t lo = 0, hi = 0;
        bool automatic = true;
        vcs_reward_category_band(VCS_REWARD_CATEGORY_SECURITY_FIX, &lo,
                                 &hi, &automatic);
        ZR_CHECK("enqueue: security-fix band reflects the table",
                 lo == 500 && hi == 5000 && !automatic);
    }
    return failures;
}

/* The placeholder token id is the frozen 32 ASCII bytes. */
static int zr_enq_placeholder(void)
{
    int failures = 0;
    {
        const uint8_t *id_bytes = vcs_reward_placeholder_token_id();
        char hex[65];
        vcs_reward_placeholder_token_id_hex(hex);
        ZR_CHECK("enqueue: placeholder token id is the frozen constant",
                 memcmp(id_bytes, VCS_REWARD_PLACEHOLDER_TOKEN_ID_TEXT,
                        32) == 0 &&
                 strlen(VCS_REWARD_PLACEHOLDER_TOKEN_ID_TEXT) == 32 &&
                 strlen(hex) == 64);
    }
    return failures;
}
static int t_enqueue(void)
{
    int failures = 0;
    char store[4400];
    zr_store(store, sizeof(store), "enqueue");
    zr_rm_rf("test-tmp/zr_enqueue_x"); /* no-op guard */
    char datadir[4400];
    snprintf(datadir, sizeof(datadir), "test-tmp/zr_enqueue_%ld",
             (long)getpid());
    zr_rm_rf(datadir);

    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    ZR_CHECK("enqueue: empty store loads", l != NULL);
    if (!l)
        return failures + 1;

    failures += zr_enq_queue(l);
    failures += zr_enq_evidence(l);
    failures += zr_enq_names();
    vcs_reward_ledger_free(l);

    failures += zr_enq_placeholder();
    zr_rm_rf(datadir);
    return failures;
}

/* ── 2. replay + 3. roundtrip (library) ─────────────────────────────── */
static int zr_rt_queue(const char *store, uint8_t id_auto1[32],
                       uint8_t id_auto2[32], uint8_t id_claim[32])
{
    int failures = 0;
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    ZR_CHECK("roundtrip: two autos + one claim queue",
             zr_auto(l, 10, 10, VCS_REWARD_CATEGORY_NEW_PACKAGE, 600,
                     10, id_auto1) == VCS_REWARD_ENQUEUE_OK &&
             zr_auto(l, 11, 11, VCS_REWARD_CATEGORY_PACKAGE_UPDATE,
                     250, 11, id_auto2) == VCS_REWARD_ENQUEUE_OK &&
             zr_claim(l, 12, 12, VCS_REWARD_CATEGORY_REVIEW, 200, 12,
                      id_claim) == VCS_REWARD_ENQUEUE_OK);
    vcs_reward_ledger_free(l);
    return failures;
}
static int zr_rt_replay(struct vcs_reward_ledger *l, uint8_t id_claim[32])
{
    int failures = 0;
    struct vcs_reward_queue_tally tally;
    vcs_reward_queue_tally(l, &tally);
    ZR_CHECK("roundtrip: replay tallies 3 queued",
             vcs_reward_ledger_entry_count(l) == 3 && tally.queued == 3 &&
             tally.planned == 0 && tally.settled == 0 &&
             vcs_reward_ledger_corrupt_count(l) == 0);
    {
        const struct vcs_reward_entry *e =
            vcs_reward_ledger_find(l, id_claim);
        ZR_CHECK("roundtrip: claim replays with its evidence root",
                 e && e->kind == VCS_REWARD_KIND_CLAIM &&
                 e->has_evidence_root && e->points == 200 &&
                 e->category == VCS_REWARD_CATEGORY_REVIEW &&
                 e->state == VCS_REWARD_STATE_QUEUED);
    }
    return failures;
}
static int zr_rt_plan(struct vcs_reward_ledger *l, uint8_t id_claim[32],
                      uint8_t plan_id[32])
{
    int failures = 0;
    struct vcs_reward_plan plan;
    ZR_CHECK("roundtrip: plan builds",
             vcs_reward_plan_build(l, 100, &plan));
    ZR_CHECK("roundtrip: claim blocked with the named rule",
             plan.planned_count == 2 && plan.blocked_count == 1 &&
             plan.points_total == 850);
    {
        bool claim_blocked = false;
        for (size_t i = 0; i < plan.row_count; i++) {
            if (plan.rows[i].disposition == VCS_REWARD_DISP_BLOCKED &&
                memcmp(plan.rows[i].entry_id, id_claim, 32) == 0 &&
                strcmp(plan.rows[i].rule, VCS_REWARD_RULE_OWNER_REVIEW) ==
                    0)
                claim_blocked = true;
        }
        ZR_CHECK("roundtrip: blocked row names owner-review-required",
                 claim_blocked);
    }
    memcpy(plan_id, plan.plan_id, 32);
    ZR_CHECK("roundtrip: plan persists",
             vcs_reward_plan_persist(l, &plan) ==
                 VCS_REWARD_PLAN_PERSIST_OK);
    vcs_reward_plan_free(&plan);

    /* Determinism: same window, same ledger -> byte-identical plan id. */
    {
        struct vcs_reward_plan again;
        ZR_CHECK("roundtrip: re-plan builds",
                 vcs_reward_plan_build(l, 100, &again));
        ZR_CHECK("roundtrip: same window reproduces the plan id",
                 memcmp(again.plan_id, plan_id, 32) == 0 &&
                 again.planned_count == 2 && again.points_total == 850);
        ZR_CHECK("roundtrip: re-persist is a dedup no-op",
                 vcs_reward_plan_persist(l, &again) ==
                     VCS_REWARD_PLAN_PERSIST_DUPLICATE);
        vcs_reward_plan_free(&again);
    }
    return failures;
}
static int zr_rt_planned(struct vcs_reward_ledger *l, uint8_t id_auto1[32],
                         uint8_t plan_id[32])
{
    int failures = 0;
    struct vcs_reward_queue_tally tally;
    vcs_reward_queue_tally(l, &tally);
    ZR_CHECK("roundtrip: planned states derive after reload",
             tally.planned == 2 && tally.queued == 1);
    {
        const struct vcs_reward_entry *e =
            vcs_reward_ledger_find(l, id_auto1);
        ZR_CHECK("roundtrip: planned entry names its plan",
                 e && e->state == VCS_REWARD_STATE_PLANNED &&
                 memcmp(e->planned_by, plan_id, 32) == 0);
    }
    return failures;
}
static int zr_rt_commit(struct vcs_reward_ledger *l, uint8_t plan_id[32])
{
    int failures = 0;
    struct vcs_reward_commit_result result;
    char detail[256];
    ZR_CHECK("roundtrip: commit settles",
             vcs_reward_commit(l, plan_id, &result, detail,
                               sizeof(detail)) == VCS_REWARD_COMMIT_OK &&
             result.settled_count == 2 && result.rejected_count == 0 &&
             result.points_settled == 850 && !result.resumed);
    struct vcs_reward_receipt receipt;
    ZR_CHECK("roundtrip: receipt reads",
             vcs_reward_receipt_load(l, plan_id, &receipt) ==
                 VCS_REWARD_RECEIPT_OK);
    ZR_CHECK("roundtrip: receipt content",
             receipt.day == 100 && receipt.settled_count == 2 &&
             receipt.points_total == 850 &&
             memcmp(receipt.token_id,
                    vcs_reward_placeholder_token_id(), 32) == 0);
    {
        uint32_t sum = 0;
        for (size_t i = 0; i < receipt.row_count; i++)
            sum += receipt.rows[i].points;
        ZR_CHECK("roundtrip: receipt rows sum to the batch", sum == 850);
    }
    vcs_reward_receipt_free(&receipt);
    return failures;
}
static int zr_rt_settled(struct vcs_reward_ledger *l, uint8_t id_auto2[32],
                         uint8_t plan_id[32])
{
    int failures = 0;
    struct vcs_reward_queue_tally tally;
    struct vcs_reward_commit_result result;
    char detail[256];
    vcs_reward_queue_tally(l, &tally);
    ZR_CHECK("roundtrip: settled tallies after reload",
             tally.settled == 2 && tally.queued == 1 &&
             vcs_reward_ledger_fact_count(l) == 2);
    {
        const struct vcs_reward_entry *e =
            vcs_reward_ledger_find(l, id_auto2);
        ZR_CHECK("roundtrip: settled entry names window + plan",
                 e && e->state == VCS_REWARD_STATE_SETTLED &&
                 e->settled_day == 100 &&
                 memcmp(e->settled_by_plan, plan_id, 32) == 0);
    }

    /* Repeated settlement is a named duplicate, never a double-pay. */
    memset(&result, 0, sizeof(result));
    ZR_CHECK("roundtrip: re-settle is ALREADY_SETTLED (no double-pay)",
             vcs_reward_commit(l, plan_id, &result, detail,
                               sizeof(detail)) ==
                 VCS_REWARD_COMMIT_ALREADY_SETTLED &&
             vcs_reward_ledger_fact_count(l) == 2);
    struct vcs_reward_receipt receipt;
    ZR_CHECK("roundtrip: receipt still the original batch",
             vcs_reward_receipt_load(l, plan_id, &receipt) ==
                 VCS_REWARD_RECEIPT_OK &&
             receipt.points_total == 850);
    vcs_reward_receipt_free(&receipt);
    return failures;
}
static int t_roundtrip(void)
{
    int failures = 0;
    char store[4400], datadir[4400];
    zr_store(store, sizeof(store), "roundtrip");
    snprintf(datadir, sizeof(datadir), "test-tmp/zr_roundtrip_%ld",
             (long)getpid());
    zr_rm_rf(datadir);

    uint8_t id_auto1[32], id_auto2[32], id_claim[32];
    failures += zr_rt_queue(store, id_auto1, id_auto2, id_claim);

    /* Replay: the wires rebuild exactly. */
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    failures += zr_rt_replay(l, id_claim);

    /* Plan: the claim is blocked, the autos planned. */
    uint8_t plan_id[32];
    failures += zr_rt_plan(l, id_claim, plan_id);
    vcs_reward_ledger_free(l);

    /* Derived planned states survive a reload. */
    l = vcs_reward_ledger_load(store);
    failures += zr_rt_planned(l, id_auto1, plan_id);

    /* Commit, then receipt. */
    failures += zr_rt_commit(l, plan_id);
    vcs_reward_ledger_free(l);

    /* Settled states + facts are durable. */
    l = vcs_reward_ledger_load(store);
    failures += zr_rt_settled(l, id_auto2, plan_id);
    vcs_reward_ledger_free(l);
    zr_rm_rf(datadir);
    return failures;
}

/* ── 4. crash between commit and ledger write: replay-safe ──────────── */

/* Fixture: settle three autos, then read back the original receipt. */
static int zr_crash_settle(const char *store, uint8_t plan_id[32],
                           struct vcs_reward_receipt *before)
{
    int failures = 0;
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    struct vcs_reward_commit_result result;
    ZR_CHECK("crash: fixture settles",
             zr_auto(l, 20, 20, VCS_REWARD_CATEGORY_NEW_PACKAGE, 700, 20,
                     plan_id) == VCS_REWARD_ENQUEUE_OK &&
             zr_auto(l, 21, 20, VCS_REWARD_CATEGORY_PACKAGE_UPDATE, 300,
                     21, plan_id) == VCS_REWARD_ENQUEUE_OK &&
             zr_auto(l, 22, 21, VCS_REWARD_CATEGORY_TEST_CONTRIBUTION, 150,
                     22, plan_id) == VCS_REWARD_ENQUEUE_OK &&
             zr_settle(l, 300, plan_id, &result) ==
                 VCS_REWARD_COMMIT_OK &&
             result.settled_count == 3 && result.points_settled == 1150);
    vcs_reward_ledger_free(l);

    /* The receipt of the completed commit. */
    l = vcs_reward_ledger_load(store);
    ZR_CHECK("crash: original receipt",
             vcs_reward_receipt_load(l, plan_id, before) ==
                 VCS_REWARD_RECEIPT_OK);
    vcs_reward_ledger_free(l);
    return failures;
}

/* Re-commit after the simulated crash: resume, never double-pay. */
static int zr_crash_resume(const char *store, uint8_t plan_id[32],
                           struct vcs_reward_receipt *before, char *path,
                           size_t path_size)
{
    int failures = 0;
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    struct vcs_reward_commit_result result;
    ZR_CHECK("crash: replay sees facts without the commit record",
             vcs_reward_ledger_fact_count(l) == 3);
    memset(&result, 0, sizeof(result));
    ZR_CHECK("crash: re-commit resumes with the identical outcome",
             vcs_reward_commit(l, plan_id, &result, path /*detail*/,
                               path_size) == VCS_REWARD_COMMIT_OK &&
             result.resumed && result.settled_count == 3 &&
             result.points_settled == 1150);
    ZR_CHECK("crash: no duplicated facts after resume",
             vcs_reward_ledger_fact_count(l) == 3);
    struct vcs_reward_receipt after;
    ZR_CHECK("crash: receipt identical across the resume",
             vcs_reward_receipt_load(l, plan_id, &after) ==
                 VCS_REWARD_RECEIPT_OK &&
             after.day == before->day &&
             after.settled_count == before->settled_count &&
             after.points_total == before->points_total &&
             after.row_count == before->row_count &&
             memcmp(after.rows[0].entry_id, before->rows[0].entry_id,
                    32) == 0 &&
             after.rows[0].points == before->rows[0].points &&
             memcmp(after.token_id, before->token_id, 32) == 0);
    vcs_reward_receipt_free(before);
    vcs_reward_receipt_free(&after);

    /* And the resumed commit is itself idempotent now. */
    ZR_CHECK("crash: third commit is ALREADY_SETTLED",
             vcs_reward_commit(l, plan_id, &result, path, path_size) ==
                 VCS_REWARD_COMMIT_ALREADY_SETTLED &&
             vcs_reward_ledger_fact_count(l) == 3);
    vcs_reward_ledger_free(l);
    return failures;
}
static int t_crash_replay(void)
{
    int failures = 0;
    char store[4400], datadir[4400];
    zr_store(store, sizeof(store), "crash");
    snprintf(datadir, sizeof(datadir), "test-tmp/zr_crash_%ld",
             (long)getpid());
    zr_rm_rf(datadir);

    uint8_t plan_id[32];
    struct vcs_reward_receipt before;
    failures += zr_crash_settle(store, plan_id, &before);

    /* Simulate the crash: facts + queue transitions durable, the commit
     * record (written LAST) lost. Re-commit must resume, not double-pay. */
    char hex[65], path[4400];
    zr_hex_enc(plan_id, 32, hex);
    snprintf(path, sizeof(path), "%s/rewards/commits/%s", store, hex);
    ZR_CHECK("crash: commit record deleted (the simulated crash)",
             unlink(path) == 0);

    failures += zr_crash_resume(store, plan_id, &before, path,
                                sizeof(path));
    zr_rm_rf(datadir);
    return failures;
}

/* ── 5. period caps read the durable ledger ─────────────────────────── */

/* Weekly cap: 9800 settles on day 100; day 101 clamps to 200; day
 * 102 exhausts (deferred); day 107 leaves the trailing window. */
static int zr_caps_day100(const char *store)
{
    int failures = 0;
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    uint8_t id[32], plan_id[32];
    struct vcs_reward_commit_result result;
    ZR_CHECK("caps: 9800 settles on day 100",
             zr_auto(l, 30, 30, VCS_REWARD_CATEGORY_NEW_PACKAGE, 5000, 30,
                     id) == VCS_REWARD_ENQUEUE_OK &&
             zr_auto(l, 31, 30, VCS_REWARD_CATEGORY_NEW_PACKAGE, 4800, 31,
                     id) == VCS_REWARD_ENQUEUE_OK &&
             zr_settle(l, 100, plan_id, &result) == VCS_REWARD_COMMIT_OK &&
             result.points_settled == 9800);
    vcs_reward_ledger_free(l);
    return failures;
}
static int zr_caps_day101(const char *store)
{
    int failures = 0;
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    uint8_t id[32];
    struct vcs_reward_commit_result result;
    ZR_CHECK("caps: candidate queues for day 101",
             zr_auto(l, 32, 30, VCS_REWARD_CATEGORY_PACKAGE_UPDATE, 500, 32,
                     id) == VCS_REWARD_ENQUEUE_OK);
    struct vcs_reward_plan plan;
    ZR_CHECK("caps: day-101 plan builds from the reloaded ledger",
             vcs_reward_plan_build(l, 101, &plan));
    ZR_CHECK("caps: weekly cap clamps to the remaining 200",
             plan.planned_count == 1 && plan.row_count == 1 &&
             plan.rows[0].points_requested == 500 &&
             plan.rows[0].points_settled == 200 &&
             plan.rows[0].weekly_cap_clamped);
    ZR_CHECK("caps: clamped plan settles",
             vcs_reward_plan_persist(l, &plan) ==
                 VCS_REWARD_PLAN_PERSIST_OK &&
             vcs_reward_commit(l, plan.plan_id, &result, NULL, 0) ==
                 VCS_REWARD_COMMIT_OK &&
             result.points_settled == 200);
    vcs_reward_plan_free(&plan);
    vcs_reward_ledger_free(l);
    return failures;
}
static int zr_caps_window(const char *store)
{
    int failures = 0;
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    uint8_t id[32];
    struct vcs_reward_plan plan;
    ZR_CHECK("caps: candidate queues for day 102",
             zr_auto(l, 33, 30, VCS_REWARD_CATEGORY_PACKAGE_UPDATE, 500, 33,
                     id) == VCS_REWARD_ENQUEUE_OK);
    ZR_CHECK("caps: day-102 plan builds",
             vcs_reward_plan_build(l, 102, &plan));
    ZR_CHECK("caps: exhausted week defers with the named rule",
             plan.planned_count == 0 && plan.deferred_count == 1 &&
             strcmp(plan.rows[0].rule, VCS_REWARD_RULE_WEEKLY_CAP) == 0);
    vcs_reward_plan_free(&plan);

    /* The deferred entry stays queued; day 107 (window 101..107 drops
     * day 100's 9800) leaves room again. */
    ZR_CHECK("caps: day-107 plan builds",
             vcs_reward_plan_build(l, 107, &plan));
    ZR_CHECK("caps: trailing-window edge frees the entry on day 107",
             plan.planned_count == 1 &&
             plan.rows[0].points_settled == 500 &&
             !plan.rows[0].weekly_cap_clamped);
    vcs_reward_plan_free(&plan);
    vcs_reward_ledger_free(l);
    return failures;
}
static int zr_caps_daily(const char *store)
{
    int failures = 0;
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    uint8_t id[32];
    struct vcs_reward_plan plan;
    struct vcs_reward_commit_result result;
    for (uint8_t i = 0; i < 11; i++) {
        ZR_CHECK("caps: daily fixture entry queues",
                 zr_auto(l, (uint8_t)(40 + i), 40,
                         VCS_REWARD_CATEGORY_PACKAGE_UPDATE, 100,
                         (uint8_t)(40 + i), id) == VCS_REWARD_ENQUEUE_OK);
    }
    ZR_CHECK("caps: day-200 plan builds",
             vcs_reward_plan_build(l, 200, &plan));
    ZR_CHECK("caps: 10 settle, the 11th defers with the named rule",
             plan.planned_count == VCS_SCORE_MAX_RELEASES_PER_DAY &&
             plan.deferred_count == 1 &&
             plan.points_total == 1000);
    {
        bool daily_named = false;
        for (size_t i = 0; i < plan.row_count; i++)
            if (plan.rows[i].disposition == VCS_REWARD_DISP_DEFERRED &&
                strcmp(plan.rows[i].rule, VCS_REWARD_RULE_DAILY_CAP) == 0)
                daily_named = true;
        ZR_CHECK("caps: deferred row names daily-release-cap",
                 daily_named);
    }
    ZR_CHECK("caps: day-200 batch commits",
             vcs_reward_plan_persist(l, &plan) ==
                 VCS_REWARD_PLAN_PERSIST_OK &&
             vcs_reward_commit(l, plan.plan_id, &result, NULL, 0) ==
                 VCS_REWARD_COMMIT_OK &&
             result.settled_count == 10);
    vcs_reward_plan_free(&plan);

    /* The leftover settles the next day. */
    ZR_CHECK("caps: day-201 plan builds",
             vcs_reward_plan_build(l, 201, &plan));
    ZR_CHECK("caps: leftover release settles the next day",
             plan.planned_count == 1 && plan.rows[0].points_settled == 100);
    vcs_reward_plan_free(&plan);
    vcs_reward_ledger_free(l);
    return failures;
}
static int t_caps_from_ledger(void)
{
    int failures = 0;
    char store[4400], datadir[4400];
    zr_store(store, sizeof(store), "caps");
    snprintf(datadir, sizeof(datadir), "test-tmp/zr_caps_%ld",
             (long)getpid());
    zr_rm_rf(datadir);

    failures += zr_caps_day100(store);
    failures += zr_caps_day101(store);
    failures += zr_caps_window(store);

    /* Daily release-count cap: the 11th same-day release defers. */
    zr_rm_rf(datadir);
    failures += zr_caps_daily(store);
    zr_rm_rf(datadir);
    return failures;
}

/* ── 6. double-reward attacks ───────────────────────────────────────── */
static int t_double_reward(void)
{
    int failures = 0;
    char store[4400], datadir[4400];
    zr_store(store, sizeof(store), "double");
    snprintf(datadir, sizeof(datadir), "test-tmp/zr_double_%ld",
             (long)getpid());
    zr_rm_rf(datadir);

    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    uint8_t id1[32], id2[32], plan_id[32];
    struct vcs_reward_commit_result result;

    /* Within one window: two entries claiming the same
     * (release, contributor, category) with different facts hashes. */
    {
        uint8_t root[32], pub[33], facts1[32], facts2[32];
        zr_root(50, root);
        zr_pub(50, pub);
        zr_facts(50, facts1);
        zr_facts(51, facts2);
        ZR_CHECK("double: two claims on one release queue",
                 vcs_reward_enqueue_auto(
                     l, root, pub, VCS_REWARD_CATEGORY_NEW_PACKAGE, 500,
                     facts1, id1) == VCS_REWARD_ENQUEUE_OK &&
                 vcs_reward_enqueue_auto(
                     l, root, pub, VCS_REWARD_CATEGORY_NEW_PACKAGE, 500,
                     facts2, id2) == VCS_REWARD_ENQUEUE_OK &&
                 memcmp(id1, id2, 32) != 0);
    }
    struct vcs_reward_plan plan;
    ZR_CHECK("double: plan builds",
             vcs_reward_plan_build(l, 400, &plan));
    ZR_CHECK("double: within-batch twin excluded with the named rule",
             plan.planned_count == 1 && plan.duplicate_count == 1);
    {
        bool dup_named = false;
        for (size_t i = 0; i < plan.row_count; i++)
            if (plan.rows[i].disposition == VCS_REWARD_DISP_DUPLICATE &&
                strcmp(plan.rows[i].rule, VCS_REWARD_RULE_DUPLICATE) == 0)
                dup_named = true;
        ZR_CHECK("double: exclusion names duplicate-reward", dup_named);
    }
    memcpy(plan_id, plan.plan_id, 32);
    ZR_CHECK("double: batch settles exactly one reward",
             vcs_reward_plan_persist(l, &plan) ==
                 VCS_REWARD_PLAN_PERSIST_OK &&
             vcs_reward_commit(l, plan_id, &result, NULL, 0) ==
                 VCS_REWARD_COMMIT_OK &&
             result.settled_count == 1 && result.points_settled == 500);
    vcs_reward_plan_free(&plan);
    vcs_reward_ledger_free(l);

    /* Across windows: the twin is now a ledger duplicate, excluded from
     * every later plan (and it can never settle). */
    l = vcs_reward_ledger_load(store);
    ZR_CHECK("double: later-window plan builds",
             vcs_reward_plan_build(l, 401, &plan));
    ZR_CHECK("double: ledger duplicate excluded the next window",
             plan.planned_count == 0 && plan.duplicate_count == 1);
    vcs_reward_plan_free(&plan);
    ZR_CHECK("double: exactly one fact exists",
             vcs_reward_ledger_fact_count(l) == 1);
    vcs_reward_ledger_free(l);
    zr_rm_rf(datadir);
    return failures;
}

/* ── 7-9. commands over a fixture datadir ───────────────────────────── */

struct zr_cmd {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};
static void zr_cmd_init(struct zr_cmd *c, const char *datadir)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    zcl_command_reply_init(&c->reply, "zcl.zcode_reward_test.v1");
    (void)json_push_kv_str(&c->input, "datadir", datadir);
}
static void zr_cmd_free(struct zr_cmd *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

/* True when some row of a JSON array carries key=value (string). */
static bool zr_rows_have(const struct json_value *arr, const char *key,
                         const char *value)
{
    for (size_t i = 0; arr && json_at(arr, i); i++) {
        const char *v = json_get_str(json_get(json_at(arr, i), key));
        if (v && strcmp(v, value) == 0)
            return true;
    }
    return false;
}
static int zr_cmd_seed(const char *store)
{
    int failures = 0;
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    uint8_t id[32];
    ZR_CHECK("commands: fixture queues",
             zr_auto(l, 60, 60, VCS_REWARD_CATEGORY_NEW_PACKAGE, 900,
                     60, id) == VCS_REWARD_ENQUEUE_OK &&
             zr_auto(l, 61, 61, VCS_REWARD_CATEGORY_PACKAGE_UPDATE,
                     400, 61, id) == VCS_REWARD_ENQUEUE_OK &&
             zr_claim(l, 62, 61, VCS_REWARD_CATEGORY_SECURITY_FIX,
                      1200, 62, id) == VCS_REWARD_ENQUEUE_OK);
    vcs_reward_ledger_free(l);
    return failures;
}

/* queue: tallies + rows + claim evidence root. */
static int zr_cmd_queue(const char *datadir)
{
    int failures = 0;
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        zcl_native_handle_zcode_reward_queue(&c.request, &c.reply);
        const struct json_value *tallies =
            json_get(&c.reply.data, "tallies");
        ZR_CHECK("commands: queue tallies 3 queued",
                 json_get_int(json_get(tallies, "queued")) == 3 &&
                 json_get_int(json_get(&c.reply.data,
                                       "total_entries")) == 3);
        const struct json_value *rows = json_get(&c.reply.data, "rows");
        ZR_CHECK("commands: queue rows carry kind + state",
                 zr_rows_have(rows, "kind", "claim") &&
                 zr_rows_have(rows, "state", "queued"));
        bool evidence = false;
        for (size_t i = 0; rows && json_at(rows, i); i++)
            if (json_get_str(json_get(json_at(rows, i), "evidence_root")))
                evidence = true;
        ZR_CHECK("commands: claim row carries its evidence root",
                 evidence);
        zr_cmd_free(&c);
    }
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_str(&c.input, "state", "settled");
        zcl_native_handle_zcode_reward_queue(&c.request, &c.reply);
        ZR_CHECK("commands: state filter matches nothing yet",
                 json_get_int(json_get(&c.reply.data,
                                       "total_matches")) == 0);
        zr_cmd_free(&c);
    }
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_str(&c.input, "state", "bogus");
        zcl_native_handle_zcode_reward_queue(&c.request, &c.reply);
        ZR_CHECK("commands: BAD_STATE_FILTER named",
                 strcmp(c.reply.error.code, "BAD_STATE_FILTER") == 0);
        zr_cmd_free(&c);
    }
    return failures;
}

/* plan: input validation, exclusions named, determinism. */
static int zr_cmd_plan(const char *datadir, char *plan_hex,
                       size_t plan_hex_size)
{
    int failures = 0;
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        zcl_native_handle_zcode_reward_plan(&c.request, &c.reply);
        ZR_CHECK("commands: plan MISSING_DAY named",
                 strcmp(c.reply.error.code, "MISSING_DAY") == 0);
        zr_cmd_free(&c);
    }
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_int(&c.input, "day", -1);
        zcl_native_handle_zcode_reward_plan(&c.request, &c.reply);
        ZR_CHECK("commands: plan BAD_DAY named",
                 strcmp(c.reply.error.code, "BAD_DAY") == 0);
        zr_cmd_free(&c);
    }
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_int(&c.input, "day", 500);
        zcl_native_handle_zcode_reward_plan(&c.request, &c.reply);
        const char *pid = json_get_str(json_get(&c.reply.data, "plan_id"));
        ZR_CHECK("commands: plan assembles the batch",
                 pid && strlen(pid) == 64 &&
                 json_get_int(json_get(&c.reply.data,
                                       "entries_planned")) == 2 &&
                 json_get_int(json_get(&c.reply.data,
                                       "entries_blocked")) == 1 &&
                 json_get_int(json_get(&c.reply.data, "recipients")) == 2 &&
                 json_get_int(json_get(&c.reply.data,
                                       "points_total")) == 1300 &&
                 json_get_bool(json_get(&c.reply.data, "simulated")));
        if (pid)
            snprintf(plan_hex, plan_hex_size, "%s", pid);
        const struct json_value *exclusions =
            json_get(&c.reply.data, "exclusions");
        ZR_CHECK("commands: plan names owner-review-required",
                 zr_rows_have(exclusions, "rule",
                              VCS_REWARD_RULE_OWNER_REVIEW));
        const char *token =
            json_get_str(json_get(&c.reply.data, "placeholder_token_id"));
        char want_hex[65];
        vcs_reward_placeholder_token_id_hex(want_hex);
        ZR_CHECK("commands: plan carries the placeholder token id",
                 token && strcmp(token, want_hex) == 0);
        zr_cmd_free(&c);
    }
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_int(&c.input, "day", 500);
        zcl_native_handle_zcode_reward_plan(&c.request, &c.reply);
        const char *pid = json_get_str(json_get(&c.reply.data, "plan_id"));
        ZR_CHECK("commands: same window reproduces the plan id",
                 pid && strcmp(pid, plan_hex) == 0 &&
                 json_get_bool(json_get(&c.reply.data,
                                        "already_persisted")));
        zr_cmd_free(&c);
    }
    return failures;
}

/* queue: planned states derive from the persisted plan. */
static int zr_cmd_queue_planned(const char *datadir)
{
    int failures = 0;
    struct zr_cmd c;
    zr_cmd_init(&c, datadir);
    zcl_native_handle_zcode_reward_queue(&c.request, &c.reply);
    const struct json_value *tallies =
        json_get(&c.reply.data, "tallies");
    ZR_CHECK("commands: queue tallies 2 planned after planning",
             json_get_int(json_get(tallies, "planned")) == 2 &&
             json_get_int(json_get(tallies, "queued")) == 1);
    zr_cmd_free(&c);
    return failures;
}

/* commit: rejections first, then the settle. */
static int zr_cmd_commit(const char *datadir, const char *plan_hex)
{
    int failures = 0;
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_str(&c.input, "plan_id", "zz");
        zcl_native_handle_zcode_reward_commit(&c.request, &c.reply);
        ZR_CHECK("commands: commit BAD_PLAN_ID named",
                 strcmp(c.reply.error.code, "BAD_PLAN_ID") == 0);
        zr_cmd_free(&c);
    }
    {
        uint8_t unknown[32];
        for (size_t i = 0; i < 32; i++)
            unknown[i] = (uint8_t)(0x77 + i);
        char unknown_hex[65];
        zr_hex_enc(unknown, 32, unknown_hex);
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_str(&c.input, "plan_id", unknown_hex);
        zcl_native_handle_zcode_reward_commit(&c.request, &c.reply);
        ZR_CHECK("commands: commit UNKNOWN_PLAN named",
                 strcmp(c.reply.error.code, "UNKNOWN_PLAN") == 0);
        zr_cmd_free(&c);
    }
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_str(&c.input, "plan_id", plan_hex);
        zcl_native_handle_zcode_reward_commit(&c.request, &c.reply);
        ZR_CHECK("commands: commit settles the batch",
                 json_get_int(json_get(&c.reply.data,
                                       "settled_count")) == 2 &&
                 json_get_int(json_get(&c.reply.data,
                                       "points_settled")) == 1300 &&
                 json_get_int(json_get(&c.reply.data, "day")) == 500 &&
                 json_get_bool(json_get(&c.reply.data,
                                        "receipt_available")) &&
                 !json_get_bool(json_get(&c.reply.data, "resumed")));
        zr_cmd_free(&c);
    }
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_str(&c.input, "plan_id", plan_hex);
        zcl_native_handle_zcode_reward_commit(&c.request, &c.reply);
        ZR_CHECK("commands: re-settle is ALREADY_SETTLED",
                 strcmp(c.reply.error.code, "ALREADY_SETTLED") == 0);
        zr_cmd_free(&c);
    }
    return failures;
}

/* receipt: the durable evidence. */
static int zr_cmd_receipt(const char *datadir, const char *plan_hex)
{
    int failures = 0;
    {
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_str(&c.input, "plan_id", plan_hex);
        zcl_native_handle_zcode_reward_receipt(&c.request, &c.reply);
        const struct json_value *rows = json_get(&c.reply.data, "entries");
        const char *token =
            json_get_str(json_get(&c.reply.data, "placeholder_token_id"));
        char want_hex[65];
        vcs_reward_placeholder_token_id_hex(want_hex);
        ZR_CHECK("commands: receipt carries the settled batch",
                 json_get_int(json_get(&c.reply.data,
                                       "settled_count")) == 2 &&
                 json_get_int(json_get(&c.reply.data,
                                       "points_total")) == 1300 &&
                 json_get_int(json_get(&c.reply.data, "day")) == 500 &&
                 token && strcmp(token, want_hex) == 0 &&
                 zr_rows_have(rows, "outcome", "settled") &&
                 zr_rows_have(rows, "category", "new-package") &&
                 zr_rows_have(rows, "category", "package-update"));
        zr_cmd_free(&c);
    }
    {
        /* A second, uncommitted plan: NOT_SETTLED. */
        char plan2_hex[65] = {0};
        struct zr_cmd c;
        zr_cmd_init(&c, datadir);
        (void)json_push_kv_int(&c.input, "day", 501);
        zcl_native_handle_zcode_reward_plan(&c.request, &c.reply);
        const char *pid = json_get_str(json_get(&c.reply.data, "plan_id"));
        if (pid)
            snprintf(plan2_hex, sizeof(plan2_hex), "%s", pid);
        zr_cmd_free(&c);
        struct zr_cmd c2;
        zr_cmd_init(&c2, datadir);
        (void)json_push_kv_str(&c2.input, "plan_id", plan2_hex);
        zcl_native_handle_zcode_reward_receipt(&c2.request, &c2.reply);
        ZR_CHECK("commands: receipt NOT_SETTLED for an open plan",
                 strcmp(c2.reply.error.code, "NOT_SETTLED") == 0);
        zr_cmd_free(&c2);
        uint8_t unknown[32];
        for (size_t i = 0; i < 32; i++)
            unknown[i] = (uint8_t)(0x99 - i);
        char unknown_hex[65];
        zr_hex_enc(unknown, 32, unknown_hex);
        struct zr_cmd c3;
        zr_cmd_init(&c3, datadir);
        (void)json_push_kv_str(&c3.input, "plan_id", unknown_hex);
        zcl_native_handle_zcode_reward_receipt(&c3.request, &c3.reply);
        ZR_CHECK("commands: receipt UNKNOWN_PLAN named",
                 strcmp(c3.reply.error.code, "UNKNOWN_PLAN") == 0);
        zr_cmd_free(&c3);
    }
    return failures;
}

/* queue after settlement: the claim still waits for owner review. */
static int zr_cmd_queue_post(const char *datadir)
{
    int failures = 0;
    struct zr_cmd c;
    zr_cmd_init(&c, datadir);
    zcl_native_handle_zcode_reward_queue(&c.request, &c.reply);
    const struct json_value *tallies =
        json_get(&c.reply.data, "tallies");
    ZR_CHECK("commands: post-settle tallies",
             json_get_int(json_get(tallies, "settled")) == 2 &&
             json_get_int(json_get(tallies, "queued")) == 1 &&
             json_get_int(json_get(&c.reply.data,
                                   "settled_facts")) == 2);
    zr_cmd_free(&c);
    return failures;
}

/* contributor.show surfaces the ledger facts exactly. */
static int zr_cmd_contrib_pub1(const char *datadir, uint8_t pub1[33])
{
    int failures = 0;
    char pub1_hex[67];
    zr_hex_enc(pub1, 33, pub1_hex);
    struct zr_cmd c;
    zr_cmd_init(&c, datadir);
    (void)json_push_kv_str(&c.input, "pubkey", pub1_hex);
    zcl_native_handle_zcode_contributor_show(&c.request, &c.reply);
    const struct json_value *rw = json_get(&c.reply.data, "rewards");
    ZR_CHECK("commands: contributor earned_score from the ledger",
             rw && json_get_int(json_get(rw, "earned_score")) == 900 &&
             json_get_int(json_get(rw, "settled_entries")) == 1 &&
             json_get_int(json_get(rw, "queued_entries")) == 0 &&
             json_get_int(json_get(rw, "rejected_entries")) == 0 &&
             json_get_bool(json_get(rw, "simulated")));
    ZR_CHECK("commands: earned_score and token facts stay separate",
             rw && json_get_int(json_get(
                       rw, "token_rewards_received")) == 900 &&
             json_get(rw, "balance") == NULL &&
             json_get(rw, "current_token_balance") == NULL);
    zr_cmd_free(&c);
    return failures;
}

/* The second key with queued facts, then a key with no facts at all. */
static int zr_cmd_contrib_queued_settled_and_unknown(const char *datadir, uint8_t pub2[33])
{
    int failures = 0;
    char pub2_hex[67];
    zr_hex_enc(pub2, 33, pub2_hex);
    struct zr_cmd c2;
    zr_cmd_init(&c2, datadir);
    (void)json_push_kv_str(&c2.input, "pubkey", pub2_hex);
    zcl_native_handle_zcode_contributor_show(&c2.request, &c2.reply);
    const struct json_value *rw2 = json_get(&c2.reply.data, "rewards");
    ZR_CHECK("commands: second contributor reflects queued + settled",
             rw2 && json_get_int(json_get(rw2, "earned_score")) ==
                        400 &&
             json_get_int(json_get(rw2, "settled_entries")) == 1 &&
             json_get_int(json_get(rw2, "queued_entries")) == 1 &&
             json_get_int(json_get(rw2, "queued_points")) == 1200);
    zr_cmd_free(&c2);

    /* A key with no facts at all: zeros, stable schema. */
    uint8_t pub3[33];
    zr_pub(63, pub3);
    char pub3_hex[67];
    zr_hex_enc(pub3, 33, pub3_hex);
    struct zr_cmd c3;
    zr_cmd_init(&c3, datadir);
    (void)json_push_kv_str(&c3.input, "pubkey", pub3_hex);
    zcl_native_handle_zcode_contributor_show(&c3.request, &c3.reply);
    const struct json_value *rw3 = json_get(&c3.reply.data, "rewards");
    ZR_CHECK("commands: unknown contributor shows zero facts",
             rw3 && json_get_int(json_get(rw3, "earned_score")) == 0 &&
             json_get_int(json_get(rw3, "queued_entries")) == 0 &&
             !json_get_bool(json_get(&c3.reply.data, "has_published")));
    zr_cmd_free(&c3);
    return failures;
}
static int t_commands(void)
{
    int failures = 0;
    char datadir[4400], store[4400];
    snprintf(datadir, sizeof(datadir), "test-tmp/zr_cmd_%ld",
             (long)getpid());
    snprintf(store, sizeof(store), "%s/zcode", datadir);
    zr_rm_rf(datadir);
    ZR_CHECK("commands: datadir created", zr_mkdir_p(store));

    /* Seed the queue through the library (two autos + one claim). */
    uint8_t pub1[33], pub2[33];
    zr_pub(60, pub1);
    zr_pub(61, pub2);
    failures += zr_cmd_seed(store);

    failures += zr_cmd_queue(datadir);

    char plan_hex[65];
    failures += zr_cmd_plan(datadir, plan_hex, sizeof(plan_hex));
    failures += zr_cmd_queue_planned(datadir);

    failures += zr_cmd_commit(datadir, plan_hex);
    failures += zr_cmd_receipt(datadir, plan_hex);
    failures += zr_cmd_queue_post(datadir);

    failures += zr_cmd_contrib_pub1(datadir, pub1);
    failures += zr_cmd_contrib_queued_settled_and_unknown(datadir, pub2);
    zr_rm_rf(datadir);
    return failures;
}

#if !defined(_WIN32)
/* Controls for zr_rm_rf. Each case builds <base>/target/keep and the symbolic
 * link <base>/link -> target (a relative sibling name, so the link can only
 * resolve to the directory the case just created), runs the remover on the
 * link, and requires the link gone with the directory and the sentinel
 * content intact. The trailing-separator case passes "<base>/link/". The
 * case cleanup unlinks the link first, then removes the sentinel and the
 * two directories with non-recursive calls. */
static const char zr_nofollow_text[] = "keep-me";
static bool zr_nofollow_fixture(const char *target, const char *keep,
                                 const char *link)
{
    if (mkdir(target, 0700) != 0)
        return false;
    FILE *f = fopen(keep, "wb");
    if (!f)
        return false;
    size_t want = sizeof(zr_nofollow_text) - 1;
    bool wrote = fwrite(zr_nofollow_text, 1, want, f) == want;
    if (fclose(f) != 0 || !wrote)
        return false;
    return symlink("target", link) == 0;
}
static bool zr_nofollow_text_intact(const char *keep)
{
    char buf[32];
    FILE *f = fopen(keep, "rb");
    if (!f)
        return false;
    size_t got = fread(buf, 1, sizeof(buf), f);
    bool read_ok = ferror(f) == 0;
    bool closed = fclose(f) == 0;
    size_t want = sizeof(zr_nofollow_text) - 1;
    return read_ok && closed && got == want &&
           memcmp(buf, zr_nofollow_text, want) == 0;
}
static bool zr_nofollow_cleanup(const char *base, const char *target,
                                 const char *keep, const char *link)
{
    struct stat st;
    bool ok = true;
    if (lstat(link, &st) == 0 && unlink(link) != 0)
        ok = false;
    if (unlink(keep) != 0)
        ok = false;
    if (rmdir(target) != 0)
        ok = false;
    if (rmdir(base) != 0)
        ok = false;
    return ok;
}
static bool zr_nofollow_run(bool trailing_sep)
{
    char base[512], target[640], keep[704], link[640], arg[648];
    test_make_tmpdir(base, sizeof(base), "zcode_reward",
                     trailing_sep ? "nofollow_slash" : "nofollow_link");
    snprintf(target, sizeof(target), "%s/target", base);
    snprintf(keep, sizeof(keep), "%s/keep", target);
    snprintf(link, sizeof(link), "%s/link", base);
    snprintf(arg, sizeof(arg), trailing_sep ? "%s/" : "%s", link);

    bool linked = zr_nofollow_fixture(target, keep, link);
    bool removed = false;
    if (linked)
        removed = zr_rm_rf(arg);

    struct stat st;
    bool link_gone = lstat(link, &st) != 0 && errno == ENOENT;
    bool kept = zr_nofollow_text_intact(keep);
    bool target_kept = stat(target, &st) == 0 && S_ISDIR(st.st_mode);
    bool clean = zr_nofollow_cleanup(base, target, keep, link);

    bool ok = linked & removed & link_gone & kept & target_kept & clean;
    if (!ok)
        printf("  zcode_reward: nofollow (%s) linked=%d removed=%d link_gone=%d "
               "kept=%d target_kept=%d clean=%d\n",
               trailing_sep ? "trailing separator" : "plain link", linked,
               removed, link_gone, kept, target_kept, clean);
    return ok;
}
static int zr_nofollow_plain_link(void)
{
    int failures = 0;
    ZR_CHECK("remover unlinks a symbolic link and keeps its target",
          zr_nofollow_run(false));
    return failures;
}
static int zr_nofollow_trailing_sep(void)
{
    int failures = 0;
    ZR_CHECK("remover keeps the target of a symbolic link named with a trailing separator",
          zr_nofollow_run(true));
    return failures;
}
#endif /* !_WIN32 */

/* Deliberately alter isolated durable wires, never a live ledger. */
static bool zr_wire_patch(const char *path, long offset,
                           const void *bytes, size_t count)
{
    FILE *f = fopen(path, "r+b");
    if (!f) return false;
    bool ok = fseek(f, offset, SEEK_SET) == 0 &&
              fwrite(bytes, 1, count, f) == count;
    return fclose(f) == 0 && ok;
}
static int zr_incomplete_store(const char *leaf, bool corrupt)
{
    int failures = 0;
    char store[512], path[768];
    test_make_tmpdir(store, sizeof(store), "zcode_reward", leaf);
    snprintf(path, sizeof(path), "%s/rewards", store);
    ZR_CHECK("incomplete: fixture root", zr_mkdir_p(path));
    snprintf(path, sizeof(path), "%s/rewards/%s", store, leaf);
    if (corrupt) {
        ZR_CHECK("incomplete: ledger directory", zr_mkdir_p(path));
        size_t n = strlen(path);
        snprintf(path + n, sizeof(path) - n, "/%064u", 1u);
    }
    FILE *f = fopen(path, "wb");
    ZR_CHECK("incomplete: unreadable directory or corrupt wire fixture", f != NULL);
    if (f) fclose(f);
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    ZR_CHECK("incomplete: replay flags missing authority", l &&
             (corrupt ? vcs_reward_ledger_corrupt_count(l) > 0 :
                        vcs_reward_ledger_truncated(l)));
    struct vcs_reward_plan plan;
    ZR_CHECK("incomplete: planning refused", !vcs_reward_plan_build(l, 100, &plan));
    vcs_reward_plan_free(&plan);
    uint8_t id[32] = {1};
    struct vcs_reward_commit_result result;
    ZR_CHECK("incomplete: committing refused",
             vcs_reward_commit(l, id, &result, NULL, 0) == VCS_REWARD_COMMIT_IO);
    vcs_reward_ledger_free(l);
    zr_rm_rf(store);
    return failures;
}
static int zr_negative_plan(void)
{
    int failures = 0;
    char store[512], path[768], hex[65];
    test_make_tmpdir(store, sizeof(store), "zcode_reward", "negative_day");
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    struct vcs_reward_plan plan = {.day = -1};
    uint8_t day[8];
    memset(day, 0xff, sizeof(day));
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    const uint8_t domain[] = "zcl.zcode_reward_plan.v1";
    sha3_256_write(&hash, domain, sizeof(domain) - 1);
    sha3_256_write(&hash, day, sizeof(day));
    sha3_256_finalize(&hash, plan.plan_id);
    ZR_CHECK("negative day: canonical malicious wire persisted",
             vcs_reward_plan_persist(l, &plan) == VCS_REWARD_PLAN_PERSIST_OK);
    zr_hex_enc(plan.plan_id, 32, hex);
    snprintf(path, sizeof(path), "%s/rewards/plans/%s", store, hex);
    struct vcs_reward_commit_result result;
    ZR_CHECK("negative day: fresh plan decoder refuses",
             vcs_reward_commit(l, plan.plan_id, &result, NULL, 0) == VCS_REWARD_COMMIT_IO);
    vcs_reward_ledger_free(l);
    l = vcs_reward_ledger_load(store);
    ZR_CHECK("negative day: replay decoder refuses", vcs_reward_ledger_corrupt_count(l) == 1);
    vcs_reward_ledger_free(l);
    zr_rm_rf(store);
    return failures;
}
static int zr_bound_receipt_resume(void)
{
    int failures = 0;
    char store[512], path[768], hex[65];
    test_make_tmpdir(store, sizeof(store), "zcode_reward", "binding");
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    uint8_t id[32], pid[32];
    struct vcs_reward_commit_result result;
    ZR_CHECK("binding: fixture settled",
             zr_auto(l, 91, 91, VCS_REWARD_CATEGORY_NEW_PACKAGE, 700, 91, id) == VCS_REWARD_ENQUEUE_OK &&
             zr_settle(l, 100, pid, &result) == VCS_REWARD_COMMIT_OK);
    zr_hex_enc(pid, 32, hex);
    snprintf(path, sizeof(path), "%s/rewards/commits/%s", store, hex);
    uint8_t wrong[32] = {0};
    ZR_CHECK("binding: receipt id swapped", zr_wire_patch(path, 12, wrong, 32));
    struct vcs_reward_receipt receipt;
    ZR_CHECK("binding: swapped receipt refused",
             vcs_reward_receipt_load(l, pid, &receipt) == VCS_REWARD_RECEIPT_IO);
    vcs_reward_receipt_free(&receipt);
    ZR_CHECK("binding: interrupted commit fixture", unlink(path) == 0);
    vcs_reward_ledger_free(l);
    zr_hex_enc(id, 32, hex);
    snprintf(path, sizeof(path), "%s/rewards/ledger/%s", store, hex);
    const uint8_t points[4] = {0x58, 2, 0, 0}; /* durable 600, plan 700 */
    ZR_CHECK("binding: durable fact differs", zr_wire_patch(path, 16, points, 4));
    l = vcs_reward_ledger_load(store);
    ZR_CHECK("binding: resume reports durable points",
             vcs_reward_commit(l, pid, &result, NULL, 0) == VCS_REWARD_COMMIT_OK &&
             result.resumed && result.settled_count == 1 && result.points_settled == 600);
    ZR_CHECK("binding: resumed receipt agrees with durable fact",
             vcs_reward_receipt_load(l, pid, &receipt) == VCS_REWARD_RECEIPT_OK &&
             receipt.points_total == 600);
    vcs_reward_receipt_free(&receipt);
    vcs_reward_ledger_free(l);
    zr_rm_rf(store);
    return failures;
}
static int zr_plan_oom_retry(void)
{
    int failures = 0;
    char store[512];
    test_make_tmpdir(store, sizeof(store), "zcode_reward", "oom_retry");
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    uint8_t id[32];
    struct vcs_reward_plan plan;
    ZR_CHECK("oom: fixture planned",
             zr_auto(l, 92, 92, VCS_REWARD_CATEGORY_NEW_PACKAGE, 700, 92, id) == VCS_REWARD_ENQUEUE_OK &&
             vcs_reward_plan_build(l, 100, &plan));
    zcl_alloc_fault_fail_next("reward_plan_refs");
    ZR_CHECK("oom: persist refuses allocation failure",
             vcs_reward_plan_persist(l, &plan) == VCS_REWARD_PLAN_PERSIST_IO);
    zcl_alloc_fault_clear();
    ZR_CHECK("oom: retry registers complete plan",
             vcs_reward_plan_persist(l, &plan) == VCS_REWARD_PLAN_PERSIST_OK);
    struct vcs_reward_queue_tally tally;
    vcs_reward_queue_tally(l, &tally);
    ZR_CHECK("oom: retry derives planned state", tally.planned == 1);
    vcs_reward_plan_free(&plan);
    vcs_reward_ledger_free(l);
    zr_rm_rf(store);
    return failures;
}

static bool zr_full_fact_fixture(const char *store)
{
    char dir[768], path[896], hex[65];
    snprintf(dir, sizeof(dir), "%s/rewards/ledger", store);
    if (!zr_mkdir_p(dir)) return false;
    for (uint32_t i = 0; i < VCS_REWARD_MAX_FACTS; i++) {
        uint8_t wire[181] = {0};
        memcpy(wire, "ZRF1", 4);
        wire[16] = 1; /* points; all history belongs to a different key */
        wire[20] = (uint8_t)i;
        wire[21] = (uint8_t)(i >> 8);
        zr_hex_enc(wire + 20, 32, hex);
        snprintf(path, sizeof(path), "%s/%s", dir, hex);
        FILE *f = fopen(path, "wb");
        if (!f) return false;
        bool ok = fwrite(wire, 1, sizeof(wire), f) == sizeof(wire);
        if (fclose(f) != 0 || !ok) return false;
    }
    return true;
}
static int zr_fact_limit(void)
{
    int failures = 0;
    char store[512];
    test_make_tmpdir(store, sizeof(store), "zcode_reward", "fact_limit");
    ZR_CHECK("fact limit: complete capped ledger fixture", zr_full_fact_fixture(store));
    struct vcs_reward_ledger *l = vcs_reward_ledger_load(store);
    ZR_CHECK("fact limit: cap is valid, not truncated",
             vcs_reward_ledger_fact_count(l) == VCS_REWARD_MAX_FACTS &&
             !vcs_reward_ledger_truncated(l));
    uint8_t id[32], pid[32];
    struct vcs_reward_commit_result result;
    ZR_CHECK("fact limit: no runtime append beyond load bound",
             zr_auto(l, 93, 93, VCS_REWARD_CATEGORY_NEW_PACKAGE, 700, 93, id) == VCS_REWARD_ENQUEUE_OK &&
             zr_settle(l, 100, pid, &result) == VCS_REWARD_COMMIT_IO &&
             vcs_reward_ledger_fact_count(l) == VCS_REWARD_MAX_FACTS);
    vcs_reward_ledger_free(l);
    l = vcs_reward_ledger_load(store);
    ZR_CHECK("fact limit: refused append wrote no excess fact", !vcs_reward_ledger_truncated(l));
    vcs_reward_ledger_free(l);
    zr_rm_rf(store);
    return failures;
}
int test_zcode_reward(void)
{
    printf("\n=== zcode_reward: simulated reward ledger + settlement ===\n");
    int failures = 0;
    const char *leaves[] = {"queue", "ledger", "plans", "commits"};
    for (size_t i = 0; i < 4; i++)
        failures += zr_incomplete_store(leaves[i], false);
    failures += zr_incomplete_store("ledger", true);
    failures += zr_negative_plan();
    failures += zr_bound_receipt_resume();
    failures += zr_plan_oom_retry();
    failures += zr_fact_limit();
    failures += t_enqueue();
    failures += t_roundtrip();
    failures += t_crash_replay();
    failures += t_caps_from_ledger();
    failures += t_double_reward();
    failures += t_commands();
#if !defined(_WIN32)
    failures += zr_nofollow_plain_link();
    failures += zr_nofollow_trailing_sep();
#endif
    printf("=== zcode_reward complete: %d failure(s) ===\n", failures);
    return failures;
}

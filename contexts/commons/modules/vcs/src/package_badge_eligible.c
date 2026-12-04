/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_badge_eligible — ZCODE Badge eligibility and the plan/commit
 * issuance flow. See vcs/package_badge_eligible.h for the
 * frozen contract. The evaluator is pure (facts + "today" in, verdict
 * out); the facts builder derives from the slice-3 package index, the
 * slice-8 reward ledger, and the slice-9 rank projections; the issue
 * commit re-validates against CURRENT facts and the CURRENT store
 * before writing, persists signed badge wires (dedup by badge id), and
 * writes the commit record LAST. Signing happens through the caller's
 * callback — private keys never enter contexts/commons/modules/vcs. */

#include "vcs/package_badge_eligible.h"

#include "crypto/sha3.h"
#include "base/hex.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "vcs/package_rank.h"

#include "vcs_priv.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BELIG_LOG "vcs.badge_eligible"

static const uint8_t k_domain_evidence[] = "zcl.zcode_badge_evidence.v1";

void vcs_badge_evidence_hash(enum vcs_badge_type type,
                             const uint8_t contributor[33],
                             int64_t period_first, int64_t period_last,
                             uint64_t quantity, uint8_t out[32])
{
    struct sha3_256_ctx c;
    sha3_256_init(&c);
    sha3_256_write(&c, k_domain_evidence, sizeof(k_domain_evidence));
    uint8_t b[8];
    b[0] = (uint8_t)type;
    sha3_256_write(&c, b, 1);
    sha3_256_write(&c, contributor, 33);
    vcs_wr_u64le(b, (uint64_t)period_first);
    sha3_256_write(&c, b, 8);
    vcs_wr_u64le(b, (uint64_t)period_last);
    sha3_256_write(&c, b, 8);
    vcs_wr_u64le(b, quantity);
    sha3_256_write(&c, b, 8);
    sha3_256_finalize(&c, out);
}

/* ── the facts builder ──────────────────────────────────────────────── */

struct belig_pub_release {
    uint64_t sequence;
    uint8_t root[32];
};

static int belig_pub_release_cmp(const void *a, const void *b)
{
    const struct belig_pub_release *ra = a;
    const struct belig_pub_release *rb = b;
    if (ra->sequence != rb->sequence)
        return ra->sequence < rb->sequence ? -1 : 1;
    return memcmp(ra->root, rb->root, 32);
}

/* Distinct roots in release order determine the first and tenth milestones. */
static void belig_publish_roots(const struct belig_pub_release *rels, size_t n,
                                struct vcs_badge_facts *out)
{
    size_t distinct_count = 0;
    for (size_t i = 0; i < n; i++) {
        bool seen = false;
        for (size_t j = 0; j < i && !seen; j++)
            seen = memcmp(rels[j].root, rels[i].root, 32) == 0;
        if (seen)
            continue;
        if (distinct_count == 0) {
            out->has_first_package = true;
            memcpy(out->first_package_root, rels[i].root, 32);
        }
        distinct_count++;
        if (distinct_count == VCS_BADGE_TEN_PACKAGES_COUNT &&
            !out->has_tenth_package) {
            out->has_tenth_package = true;
            memcpy(out->tenth_package_root, rels[i].root, 32);
        }
    }
    out->distinct_package_count = (uint32_t)distinct_count;
}

/* Publish facts: the contributor's releases in sequence order; the first
 * package root and the 10th DISTINCT root by first appearance. */
static void belig_facts_publish(const uint8_t contributor[33],
                                const struct vcs_package_index *index,
                                struct vcs_badge_facts *out)
{
    if (!index)
        return;
    char pub_hex[67];
    zcl_hex_encode(contributor, 33, pub_hex);
    size_t count = vcs_package_index_count(index);
    struct belig_pub_release *rels =
        zcl_calloc(count ? count : 1, sizeof(*rels), "belig_pub_releases");
    if (!rels) {
        LOG_ERROR(BELIG_LOG, "alloc %zu publish rows", count);
        return;
    }
    size_t n = 0;
    for (size_t i = 0; i < count; i++) {
        const struct vcs_package_index_entry *e =
            vcs_package_index_at(index, i);
        if (!e || strcmp(e->publisher_hex, pub_hex) != 0)
            continue;
        rels[n].sequence = e->publisher_sequence;
        if (!zcl_hex_decode_lower(e->package_root_hex, rels[n].root, 32))
            continue;
        n++;
    }
    qsort(rels, n, sizeof(*rels), belig_pub_release_cmp);
    out->release_count = (uint32_t)n;
    belig_publish_roots(rels, n, out);
    free(rels);
}

struct belig_test_fact {
    int64_t day;
    uint8_t entry_id[32];
    uint8_t release_root[32];
    uint32_t points;
};

static int belig_test_fact_cmp(const void *a, const void *b)
{
    const struct belig_test_fact *fa = a;
    const struct belig_test_fact *fb = b;
    if (fa->day != fb->day)
        return fa->day < fb->day ? -1 : 1;
    return memcmp(fa->entry_id, fb->entry_id, 32);
}

/* The earliest settled fact of `category` by (day, entry id). */
static void belig_earliest_category(
    const struct vcs_reward_fact_view *facts, const bool *mine,
    size_t fact_count, enum vcs_reward_category category, bool *has_out,
    int64_t *day_out, uint8_t root_out[32])
{
    int64_t best_day = INT64_MAX;
    const uint8_t *best_id = NULL;
    const uint8_t *best_root = NULL;
    for (size_t i = 0; i < fact_count; i++) {
        if (!mine[i] || facts[i].category != category)
            continue;
        if (facts[i].day < best_day ||
            (facts[i].day == best_day &&
             memcmp(facts[i].entry_id, best_id, 32) < 0)) {
            best_day = facts[i].day;
            best_id = facts[i].entry_id;
            best_root = facts[i].release_root;
        }
    }
    if (best_root) {
        *has_out = true;
        *day_out = best_day;
        memcpy(root_out, best_root, 32);
    }
}

/* The hundred-tests crossing: cumulative settled test points in
 * (day, entry id) order; the first day the threshold is reached. */
static void belig_hundred_tests(struct belig_test_fact *tests,
                                size_t test_count, struct vcs_badge_facts *out)
{
    qsort(tests, test_count, sizeof(*tests), belig_test_fact_cmp);
    uint64_t cumulative = 0;
    for (size_t i = 0; i < test_count && !out->hundred_tests_crossed; i++) {
        cumulative += tests[i].points;
        if (cumulative >= VCS_BADGE_HUNDRED_TESTS_POINTS) {
            out->hundred_tests_crossed = true;
            out->hundred_tests_day = tests[i].day;
            memcpy(out->hundred_tests_root, tests[i].release_root, 32);
        }
    }
}

/* Ledger facts: spans, thresholds, per-category firsts, and the
 * whole-ledger earliest day. */
static void belig_facts_ledger(const uint8_t contributor[33],
                               const struct vcs_reward_ledger *ledger,
                               struct vcs_badge_facts *out)
{
    if (!ledger)
        return;
    size_t fact_count = vcs_reward_ledger_fact_count(ledger);
    if (fact_count == 0)
        return;
    struct vcs_reward_fact_view *facts =
        zcl_calloc(fact_count, sizeof(*facts), "belig_facts");
    bool *mine = zcl_calloc(fact_count, sizeof(*mine), "belig_mine");
    struct belig_test_fact *tests =
        zcl_calloc(fact_count, sizeof(*tests), "belig_tests");
    if (!facts || !mine || !tests) {
        LOG_ERROR(BELIG_LOG, "alloc %zu fact rows", fact_count);
        free(facts);
        free(mine);
        free(tests);
        return;
    }
    size_t test_count = 0;
    out->ledger_any = true;
    out->ledger_earliest_day = INT64_MAX;
    for (size_t i = 0; i < fact_count; i++) {
        if (!vcs_reward_ledger_fact_at(ledger, i, &facts[i]))
            continue;
        if (facts[i].day < out->ledger_earliest_day)
            out->ledger_earliest_day = facts[i].day;
        if (memcmp(facts[i].contributor, contributor, 33) != 0)
            continue;
        mine[i] = true;
        if (!out->has_settled) {
            out->has_settled = true;
            out->earliest_settled_day = facts[i].day;
            out->latest_settled_day = facts[i].day;
        } else {
            if (facts[i].day < out->earliest_settled_day)
                out->earliest_settled_day = facts[i].day;
            if (facts[i].day > out->latest_settled_day)
                out->latest_settled_day = facts[i].day;
        }
        if (facts[i].category == VCS_REWARD_CATEGORY_TEST_CONTRIBUTION) {
            struct belig_test_fact *t = &tests[test_count++];
            t->day = facts[i].day;
            memcpy(t->entry_id, facts[i].entry_id, 32);
            memcpy(t->release_root, facts[i].release_root, 32);
            t->points = facts[i].points;
            out->test_points_total += facts[i].points;
        }
    }
    belig_hundred_tests(tests, test_count, out);
    belig_earliest_category(facts, mine, fact_count,
                            VCS_REWARD_CATEGORY_BUG_FIX_REGRESSION,
                            &out->has_bug_fix, &out->bug_fix_day,
                            out->bug_fix_root);
    belig_earliest_category(facts, mine, fact_count,
                            VCS_REWARD_CATEGORY_SECURITY_FIX,
                            &out->has_security_fix, &out->security_fix_day,
                            out->security_fix_root);
    belig_earliest_category(facts, mine, fact_count,
                            VCS_REWARD_CATEGORY_BUILD_REPRODUCTION,
                            &out->has_reproduction, &out->reproduction_day,
                            out->reproduction_root);
    free(facts);
    free(mine);
    free(tests);
}

/* Rank-1 facts: true when the contributor holds rank 1 overall in the
 * `period` window containing `today_day` (the same projection the
 * leaderboard leaves serve). */
static void belig_facts_rank_one(const uint8_t contributor[33],
                                 const struct vcs_reward_ledger *ledger,
                                 enum vcs_rank_period period,
                                 int64_t today_day, bool *top_out,
                                 uint64_t *points_out)
{
    *top_out = false;
    *points_out = 0;
    if (!ledger)
        return;
    struct vcs_rank_window window;
    if (!vcs_rank_window_for(period, today_day, &window))
        return;
    struct vcs_rank_projection *p =
        vcs_rank_projection_build(ledger, &window);
    if (!p)
        return;
    struct vcs_rank_entry first;
    size_t total = vcs_rank_table(p, VCS_RANK_CATEGORY_OVERALL, &first, 1);
    if (total > 0 && memcmp(first.contributor, contributor, 33) == 0) {
        *top_out = true;
        *points_out = first.points;
    }
    vcs_rank_projection_free(p);
}

void vcs_badge_facts_build(const uint8_t contributor[33],
                           const struct vcs_package_index *index,
                           const struct vcs_reward_ledger *ledger,
                           int64_t today_day, struct vcs_badge_facts *out)
{
    if (!contributor || !out) {
        LOG_ERROR(BELIG_LOG, "null facts build");
        return;
    }
    memset(out, 0, sizeof(*out));
    belig_facts_publish(contributor, index, out);
    belig_facts_ledger(contributor, ledger, out);
    belig_facts_rank_one(contributor, ledger, VCS_RANK_PERIOD_DAILY,
                         today_day, &out->top_daily,
                         &out->top_daily_points);
    belig_facts_rank_one(contributor, ledger, VCS_RANK_PERIOD_WEEKLY,
                         today_day, &out->top_weekly,
                         &out->top_weekly_points);
    belig_facts_rank_one(contributor, ledger, VCS_RANK_PERIOD_MONTHLY,
                         today_day, &out->top_monthly,
                         &out->top_monthly_points);
}

/* ── the pure evaluator ─────────────────────────────────────────────── */

static void belig_eval_period(struct vcs_badge_eval *out, int64_t first,
                              int64_t last)
{
    out->period_first = first;
    out->period_last = last;
}

static void belig_eval_unavailable(struct vcs_badge_eval *out,
                                   const char *reason)
{
    out->available = false;
    out->eligible = false;
    snprintf(out->detail, sizeof(out->detail), "%s", reason);
}

static void belig_eval_no(struct vcs_badge_eval *out, const char *fmt, ...)
{
    out->eligible = false;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(out->detail, sizeof(out->detail), fmt, ap);
    va_end(ap);
}

static bool belig_eval_publication(enum vcs_badge_type type,
                                   const struct vcs_badge_facts *facts,
                                   struct vcs_badge_eval *out)
{
    switch (type) {
    case VCS_BADGE_FIRST_PACKAGE:
        if (!facts->has_first_package) {
            belig_eval_no(out, "no published releases");
            return true;
        }
        out->eligible = true;
        memcpy(out->evidence_root, facts->first_package_root, 32);
        snprintf(out->detail, sizeof(out->detail),
                 "%u release(s) published", facts->release_count);
        return true;

    case VCS_BADGE_TEN_PACKAGES:
        if (!facts->has_tenth_package) {
            belig_eval_no(out, "%u distinct packages (need %u)",
                          facts->distinct_package_count,
                          (unsigned)VCS_BADGE_TEN_PACKAGES_COUNT);
            return true;
        }
        out->eligible = true;
        memcpy(out->evidence_root, facts->tenth_package_root, 32);
        snprintf(out->detail, sizeof(out->detail),
                 "%u distinct packages published",
                 facts->distinct_package_count);
        return true;

    default: break;
    }
    return true;
}

static bool belig_eval_points(const struct vcs_badge_facts *facts,
                              struct vcs_badge_eval *out)
{
    if (!facts->hundred_tests_crossed) {
        belig_eval_no(out, "%llu settled test points (need %u)",
                      (unsigned long long)facts->test_points_total,
                      (unsigned)VCS_BADGE_HUNDRED_TESTS_POINTS);
        return true;
    }
    out->eligible = true;
    belig_eval_period(out, facts->hundred_tests_day,
                      facts->hundred_tests_day);
    memcpy(out->evidence_root, facts->hundred_tests_root, 32);
    snprintf(out->detail, sizeof(out->detail),
             "%llu settled test points crossed %u on day %lld",
             (unsigned long long)facts->test_points_total,
             (unsigned)VCS_BADGE_HUNDRED_TESTS_POINTS,
             (long long)facts->hundred_tests_day);
    return true;

}

static bool belig_eval_award(struct vcs_badge_eval *out, int64_t day,
                             const uint8_t root[32], const char *label)
{
    out->eligible = true;
    belig_eval_period(out, day, day);
    memcpy(out->evidence_root, root, 32);
    snprintf(out->detail, sizeof(out->detail),
             "first settled %s on day %lld", label, (long long)day);
    return true;
}

static bool belig_eval_reward(enum vcs_badge_type type,
                              const struct vcs_badge_facts *facts,
                              struct vcs_badge_eval *out)
{
    switch (type) {
    case VCS_BADGE_BUG_HUNTER:
        if (!facts->has_bug_fix) {
            belig_eval_no(out, "no settled bug-fix-with-regression-test "
                               "reward (manual categories settle after "
                               "owner review, slice 14)");
            return true;
        }
        return belig_eval_award(out, facts->bug_fix_day,
                                facts->bug_fix_root, "bug fix");
    case VCS_BADGE_SECURITY_RESEARCHER:
        if (!facts->has_security_fix) {
            belig_eval_no(out, "no settled security-fix reward (manual "
                               "categories settle after owner review, "
                               "slice 14)");
            return true;
        }
        return belig_eval_award(out, facts->security_fix_day,
                                facts->security_fix_root, "security fix");
    case VCS_BADGE_REPRODUCIBLE_BUILDER:
        if (!facts->has_reproduction) {
            belig_eval_no(out, "no settled independent-build-reproduction "
                               "reward (manual categories settle after "
                               "owner review, slice 14)");
            return true;
        }
        return belig_eval_award(out, facts->reproduction_day,
                                facts->reproduction_root, "build reproduction");
    default:
        return true;
    }
}

static bool belig_eval_rank(enum vcs_badge_type type,
                            const uint8_t contributor[33],
                            const struct vcs_badge_facts *facts,
                            int64_t today_day, struct vcs_badge_eval *out)
{
    enum vcs_rank_period period =
        type == VCS_BADGE_TOP_DAILY    ? VCS_RANK_PERIOD_DAILY
        : type == VCS_BADGE_TOP_WEEKLY ? VCS_RANK_PERIOD_WEEKLY
                                       : VCS_RANK_PERIOD_MONTHLY;
    bool top = type == VCS_BADGE_TOP_DAILY    ? facts->top_daily
               : type == VCS_BADGE_TOP_WEEKLY ? facts->top_weekly
                                              : facts->top_monthly;
    uint64_t points =
        type == VCS_BADGE_TOP_DAILY    ? facts->top_daily_points
        : type == VCS_BADGE_TOP_WEEKLY ? facts->top_weekly_points
                                       : facts->top_monthly_points;
    const char *label = type == VCS_BADGE_TOP_DAILY    ? "day"
                        : type == VCS_BADGE_TOP_WEEKLY ? "ISO week"
                                                       : "month";
    if (!top) {
        belig_eval_no(out, "not rank 1 overall for the current %s",
                      label);
        return true;
    }
    struct vcs_rank_window window;
    if (!vcs_rank_window_for(period, today_day, &window))
        LOG_RETURN(false, BELIG_LOG, "window for %s", label);
    out->eligible = true;
    belig_eval_period(out, window.first_day, window.last_day);
    vcs_badge_evidence_hash(type, contributor, window.first_day,
                            window.last_day, points,
                            out->evidence_root);
    snprintf(out->detail, sizeof(out->detail),
             "rank 1 overall with %llu points for the %s",
             (unsigned long long)points, label);
    return true;
}

static bool belig_eval_tenure(enum vcs_badge_type type,
                              const uint8_t contributor[33],
                              const struct vcs_badge_facts *facts,
                              struct vcs_badge_eval *out)
{
    switch (type) {
    case VCS_BADGE_ONE_YEAR_MAINTAINER:
        if (!facts->has_settled ||
            facts->latest_settled_day - facts->earliest_settled_day <
                VCS_BADGE_ONE_YEAR_SPAN_DAYS) {
            belig_eval_no(out, "settled span %lld days (need %d)",
                          (long long)(facts->has_settled
                                          ? facts->latest_settled_day -
                                                facts->earliest_settled_day
                                          : 0),
                          VCS_BADGE_ONE_YEAR_SPAN_DAYS);
            return true;
        }
        {
            int64_t achievement_day =
                facts->earliest_settled_day + VCS_BADGE_ONE_YEAR_SPAN_DAYS;
            int64_t span =
                facts->latest_settled_day - facts->earliest_settled_day;
            out->eligible = true;
            belig_eval_period(out, achievement_day, achievement_day);
            vcs_badge_evidence_hash(type, contributor, achievement_day,
                                    achievement_day, (uint64_t)span,
                                    out->evidence_root);
            snprintf(out->detail, sizeof(out->detail),
                     "maintained %lld days (settled days %lld..%lld)",
                     (long long)span,
                     (long long)facts->earliest_settled_day,
                     (long long)facts->latest_settled_day);
        }
        return true;

    case VCS_BADGE_EARLY_ZCODE_CONTRIBUTOR:
        if (!facts->has_settled || !facts->ledger_any ||
            facts->earliest_settled_day >
                facts->ledger_earliest_day + VCS_BADGE_EARLY_WINDOW_DAYS) {
            belig_eval_no(out,
                          facts->has_settled
                              ? "first settled day %lld is outside the "
                                "%d-day pioneer window of the ledger's "
                                "first settled day %lld"
                              : "no settled rewards",
                          (long long)facts->earliest_settled_day,
                          VCS_BADGE_EARLY_WINDOW_DAYS,
                          (long long)facts->ledger_earliest_day);
            return true;
        }
        out->eligible = true;
        vcs_badge_evidence_hash(type, contributor, VCS_BADGE_PERIOD_NONE,
                                VCS_BADGE_PERIOD_NONE,
                                (uint64_t)facts->earliest_settled_day,
                                out->evidence_root);
        snprintf(out->detail, sizeof(out->detail),
                 "first settled day %lld within %d days of the ledger's "
                 "first settled day %lld",
                 (long long)facts->earliest_settled_day,
                 VCS_BADGE_EARLY_WINDOW_DAYS,
                 (long long)facts->ledger_earliest_day);
        return true;

    default: break;
    }
    return true;
}

static bool belig_eval_available(enum vcs_badge_type type,
                                 const uint8_t contributor[33],
                                 const struct vcs_badge_facts *facts,
                                 int64_t today_day, struct vcs_badge_eval *out)
{
    switch (type) {
    case VCS_BADGE_FIRST_PACKAGE:
    case VCS_BADGE_TEN_PACKAGES:
        return belig_eval_publication(type, facts, out);
    case VCS_BADGE_HUNDRED_TESTS:
        return belig_eval_points(facts, out);
    case VCS_BADGE_BUG_HUNTER:
    case VCS_BADGE_SECURITY_RESEARCHER:
    case VCS_BADGE_REPRODUCIBLE_BUILDER:
        return belig_eval_reward(type, facts, out);
    case VCS_BADGE_TOP_DAILY:
    case VCS_BADGE_TOP_WEEKLY:
    case VCS_BADGE_TOP_MONTHLY:
        return belig_eval_rank(type, contributor, facts, today_day, out);
    case VCS_BADGE_ONE_YEAR_MAINTAINER:
    case VCS_BADGE_EARLY_ZCODE_CONTRIBUTOR:
        return belig_eval_tenure(type, contributor, facts, out);
    case VCS_BADGE_POPULAR_PACKAGE:
    case VCS_BADGE_RARE_PACKAGE_SEEDER:
    case VCS_BADGE_TYPE_COUNT:
        break;
    }
    return true;
}

bool vcs_badge_evaluate(enum vcs_badge_type type,
                        const uint8_t contributor[33],
                        const struct vcs_badge_facts *facts,
                        int64_t today_day, struct vcs_badge_eval *out)
{
    if (!contributor || !facts || !out)
        LOG_RETURN(false, BELIG_LOG, "null evaluate");
    if (type < VCS_BADGE_FIRST_PACKAGE || type >= VCS_BADGE_TYPE_COUNT)
        LOG_RETURN(false, BELIG_LOG, "badge type %d out of range",
                   (int)type);
    memset(out, 0, sizeof(*out));
    out->type = type;
    out->available = vcs_badge_type_available(type);
    out->period_first = VCS_BADGE_PERIOD_NONE;
    out->period_last = VCS_BADGE_PERIOD_NONE;
    snprintf(out->detail, sizeof(out->detail), "not eligible");
    if (!out->available) {
        belig_eval_unavailable(
            out, "This badge cannot be checked in this version because "
                 "peer-to-peer activity evidence is unavailable. "
                 "Check again when that evidence is supported.");
        return true;
    }

    return belig_eval_available(type, contributor, facts, today_day, out);
}

/* ── plan build ─────────────────────────────────────────────────────── */

bool vcs_badge_plan_build(const struct vcs_badge_store *store,
                          const struct vcs_badge_policy *policy,
                          const uint8_t contributor[33],
                          const struct vcs_badge_facts *facts,
                          int64_t today_day, struct vcs_badge_plan *out,
                          struct vcs_badge_plan_exclusion *exclusions,
                          size_t *exclusion_count_out)
{
    if (!store || !policy || !contributor || !facts || !out ||
        !exclusions || !exclusion_count_out)
        LOG_RETURN(false, BELIG_LOG, "null plan build");
    struct vcs_badge_plan_row rows[VCS_BADGE_TYPE_COUNT];
    size_t row_count = 0;
    size_t exclusion_count = 0;
    uint64_t next_sequence =
        vcs_badge_store_max_sequence(store, policy->issuer_pubkey) + 1;
    for (size_t i = 0; i < VCS_BADGE_TYPE_COUNT; i++) {
        enum vcs_badge_type type = (enum vcs_badge_type)i;
        struct vcs_badge_eval eval;
        if (!vcs_badge_evaluate(type, contributor, facts, today_day,
                                &eval))
            LOG_RETURN(false, BELIG_LOG, "evaluate type %zu", i);
        struct vcs_badge_plan_exclusion *ex =
            &exclusions[exclusion_count];
        if (!eval.available) {
            ex->type = type;
            snprintf(ex->rule, sizeof(ex->rule), "%s",
                     VCS_BADGE_RULE_UNAVAILABLE);
            snprintf(ex->detail, sizeof(ex->detail), "%s", eval.detail);
            exclusion_count++;
            continue;
        }
        if (!eval.eligible) {
            ex->type = type;
            snprintf(ex->rule, sizeof(ex->rule), "%s",
                     VCS_BADGE_RULE_NOT_ELIGIBLE);
            snprintf(ex->detail, sizeof(ex->detail), "%s", eval.detail);
            exclusion_count++;
            continue;
        }
        if (vcs_badge_store_dedup_hit(store, policy, contributor, type,
                                      eval.period_first,
                                      eval.period_last)) {
            ex->type = type;
            snprintf(ex->rule, sizeof(ex->rule), "%s",
                     VCS_BADGE_RULE_DUPLICATE);
            snprintf(ex->detail, sizeof(ex->detail),
                     "already issued for this contributor and period: %s",
                     eval.detail);
            exclusion_count++;
            continue;
        }
        struct vcs_badge_plan_row *row = &rows[row_count++];
        memcpy(row->contributor, contributor, 33);
        row->type = type;
        row->period_first = eval.period_first;
        row->period_last = eval.period_last;
        memcpy(row->evidence_root, eval.evidence_root, 32);
        row->sequence = next_sequence++;
    }
    *exclusion_count_out = exclusion_count;
    return vcs_badge_plan_assemble(policy->policy_id,
                                   policy->issuer_pubkey, today_day, rows,
                                   row_count, out);
}

/* ── issue ──────────────────────────────────────────────────────────── */

/* Construct the exact unsigned content used for both validation and signing. */
static void belig_issue_badge(const struct vcs_badge_plan *plan,
                              const struct vcs_badge_plan_row *r,
                              struct vcs_badge *badge)
{
    memset(badge, 0, sizeof(*badge));
    badge->schema_version = VCS_PACKAGE_BADGE_VERSION;
    badge->type = (uint8_t)r->type;
    memcpy(badge->recipient, r->contributor, 33);
    badge->period_first_day = r->period_first;
    badge->period_last_day = r->period_last;
    memcpy(badge->evidence_root, r->evidence_root, 32);
    memcpy(badge->policy_id, plan->policy_id, 32);
    badge->sequence = r->sequence;
    memcpy(badge->issuer_pubkey, plan->issuer_pubkey, 33);
}

static const char *belig_issue_rule(const struct vcs_badge_eval *eval,
                                    const struct vcs_badge_plan_row *r,
                                    const struct vcs_badge_store *store,
                                    const struct vcs_badge_policy *policy,
                                    const uint8_t badge_id[32])
{
    if (!eval->available || !eval->eligible)
        return VCS_BADGE_RULE_NOT_ELIGIBLE;
    if (eval->period_first != r->period_first ||
        eval->period_last != r->period_last)
        return VCS_BADGE_RULE_PERIOD_CHANGED;
    if (memcmp(eval->evidence_root, r->evidence_root, 32) != 0)
        return VCS_BADGE_RULE_EVIDENCE_CHANGED;
    if (!vcs_badge_store_find(store, badge_id) &&
        vcs_badge_store_dedup_hit(store, policy, r->contributor, r->type,
                                  r->period_first, r->period_last))
        return VCS_BADGE_RULE_DUPLICATE;
    return NULL;
}

static bool belig_issue_sequence_conflict(
    const struct vcs_badge_store *store, const struct vcs_badge_plan *plan,
    const struct vcs_badge_plan_row *r, const uint8_t badge_id[32])
{
    if (!vcs_badge_store_find(store, badge_id)) {
        for (size_t j = 0; j < vcs_badge_store_badge_count(store); j++) {
            const struct vcs_badge *b = vcs_badge_store_at(store, j);
            if (b->sequence == r->sequence &&
                memcmp(b->issuer_pubkey, plan->issuer_pubkey, 33) == 0)
                return true;
        }
    }
    return false;
}

static enum vcs_badge_issue_error belig_issue_check_row(
    const struct vcs_badge_plan *plan, size_t i,
    const struct vcs_badge_facts *facts, const struct vcs_badge_store *store,
    const struct vcs_badge_policy *policy, char *detail, size_t detail_size)
{
    const struct vcs_badge_plan_row *r = &plan->rows[i];
    struct vcs_badge_eval eval;
    if (!vcs_badge_evaluate(r->type, r->contributor, facts,
                            plan->planned_day, &eval))
        LOG_RETURN(VCS_BADGE_ISSUE_IO, BELIG_LOG, "re-evaluate row %zu", i);
    struct vcs_badge badge;
    belig_issue_badge(plan, r, &badge);
    uint8_t badge_id[32];
    if (vcs_badge_id(&badge, badge_id) != VCS_BADGE_OK)
        LOG_RETURN(VCS_BADGE_ISSUE_IO, BELIG_LOG, "badge id for row %zu", i);
    const char *rule = belig_issue_rule(&eval, r, store, policy, badge_id);
    if (rule) {
        if (detail && detail_size > 0)
            snprintf(detail, detail_size, "row %zu (%s): %s", i,
                     vcs_badge_type_string(r->type), rule);
        return VCS_BADGE_ISSUE_STALE;
    }
    if (belig_issue_sequence_conflict(store, plan, r, badge_id)) {
        if (detail && detail_size > 0)
            snprintf(detail, detail_size, "row %zu (%s): sequence-conflict", i,
                     vcs_badge_type_string(r->type));
        return VCS_BADGE_ISSUE_STALE;
    }
    return VCS_BADGE_ISSUE_OK;
}

/* Rebuild current facts once per sorted contributor; write nothing. */
static enum vcs_badge_issue_error belig_issue_validate(
    const struct vcs_badge_plan *plan, const struct vcs_badge_store *store,
    const struct vcs_badge_policy *policy, const struct vcs_package_index *index,
    const struct vcs_reward_ledger *ledger, char *detail, size_t detail_size)
{
    struct vcs_badge_facts facts;
    bool facts_valid = false;
    uint8_t facts_contributor[33];
    memset(facts_contributor, 0, sizeof(facts_contributor));
    for (size_t i = 0; i < plan->row_count; i++) {
        const struct vcs_badge_plan_row *r = &plan->rows[i];
        if (!facts_valid || memcmp(facts_contributor, r->contributor, 33) != 0) {
            vcs_badge_facts_build(r->contributor, index, ledger,
                                  plan->planned_day, &facts);
            memcpy(facts_contributor, r->contributor, 33);
            facts_valid = true;
        }
        enum vcs_badge_issue_error err = belig_issue_check_row(
            plan, i, &facts, store, policy, detail, detail_size);
        if (err != VCS_BADGE_ISSUE_OK)
            return err;
    }
    return VCS_BADGE_ISSUE_OK;
}

static enum vcs_badge_issue_error belig_issue_persist_row(
    struct vcs_badge_store *store, const struct vcs_badge_plan *plan, size_t i,
    vcs_badge_sign_fn sign, void *sign_ctx, uint8_t badge_id[32],
    uint32_t *issued, uint32_t *replayed, char *detail, size_t detail_size)
{
    const struct vcs_badge_plan_row *r = &plan->rows[i];
    struct vcs_badge badge;
    belig_issue_badge(plan, r, &badge);
    if (vcs_badge_id(&badge, badge_id) != VCS_BADGE_OK)
        return VCS_BADGE_ISSUE_IO;
    if (vcs_badge_store_find(store, badge_id)) {
        (*replayed)++;
        return VCS_BADGE_ISSUE_OK;
    }
    if (!sign(&badge, badge_id, sign_ctx) ||
        vcs_badge_verify(&badge) != VCS_BADGE_OK) {
        if (detail && detail_size > 0)
            snprintf(detail, detail_size,
                     "row %zu (%s): the signer failed or produced a "
                     "bad signature", i, vcs_badge_type_string(r->type));
        return VCS_BADGE_ISSUE_SIGN;
    }
    uint8_t persisted_id[32];
    enum vcs_badge_persist_error perr =
        vcs_badge_store_persist(store, &badge, persisted_id);
    if (perr == VCS_BADGE_PERSIST_DUPLICATE) {
        (*replayed)++;
        return VCS_BADGE_ISSUE_OK;
    }
    if (perr != VCS_BADGE_PERSIST_OK) {
        if (detail && detail_size > 0)
            snprintf(detail, detail_size, "row %zu (%s): persist: %s", i,
                     vcs_badge_type_string(r->type),
                     vcs_badge_persist_error_string(perr));
        return VCS_BADGE_ISSUE_IO;
    }
    (*issued)++;
    return VCS_BADGE_ISSUE_OK;
}

/* Persist badge wires first and the commit record last. */
static enum vcs_badge_issue_error belig_issue_persist(
    struct vcs_badge_store *store, const struct vcs_badge_plan *plan,
    const uint8_t plan_id[32], vcs_badge_sign_fn sign, void *sign_ctx,
    struct vcs_badge_issue_result *out, char *detail, size_t detail_size)
{
    uint8_t (*badge_ids)[32] = NULL;
    if (plan->row_count > 0) {
        badge_ids = zcl_calloc(plan->row_count, sizeof(*badge_ids),
                               "badge_issue_ids");
        if (!badge_ids)
            LOG_RETURN(VCS_BADGE_ISSUE_IO, BELIG_LOG,
                       "alloc %zu badge ids", plan->row_count);
    }
    enum vcs_badge_issue_error err = VCS_BADGE_ISSUE_OK;
    uint32_t issued = 0, replayed = 0;
    for (size_t i = 0; i < plan->row_count; i++) {
        err = belig_issue_persist_row(store, plan, i, sign, sign_ctx,
                                      badge_ids[i], &issued, &replayed,
                                      detail, detail_size);
        if (err != VCS_BADGE_ISSUE_OK)
            goto done;
    }
    if (!vcs_badge_commit_record_write(store, plan_id, badge_ids,
                                       plan->row_count))
        err = VCS_BADGE_ISSUE_IO;
done:
    if (err == VCS_BADGE_ISSUE_OK) {
        out->issued_count = issued + replayed;
        out->replayed_count = replayed;
        out->resumed = replayed > 0;
    }
    free(badge_ids);
    return err;
}

static bool belig_issue_policy_matches(const struct vcs_badge_plan *plan,
                                       const struct vcs_badge_policy *policy,
                                       char *detail, size_t detail_size)
{
    if (memcmp(plan->policy_id, policy->policy_id, 32) != 0 ||
        memcmp(plan->issuer_pubkey, policy->issuer_pubkey, 33) != 0) {
        if (detail && detail_size > 0)
            snprintf(detail, detail_size,
                     "the plan's policy id or issuer key is not the "
                     "configured badge policy");
        return false;
    }
    return true;
}

enum vcs_badge_issue_error vcs_badge_issue(
    struct vcs_badge_store *store, const struct vcs_badge_policy *policy,
    const uint8_t plan_id[32], const struct vcs_package_index *index,
    const struct vcs_reward_ledger *ledger, vcs_badge_sign_fn sign,
    void *sign_ctx, struct vcs_badge_issue_result *out, char *detail,
    size_t detail_size)
{
    if (out)
        memset(out, 0, sizeof(*out));
    if (detail && detail_size > 0)
        detail[0] = '\0';
    if (!store || !policy || !plan_id || !sign || !out)
        LOG_RETURN(VCS_BADGE_ISSUE_IO, BELIG_LOG, "null issue");
    if (vcs_badge_commit_known(store, plan_id))
        return VCS_BADGE_ISSUE_ALREADY_ISSUED;
    struct vcs_badge_plan plan;
    int read = vcs_badge_plan_read(store, plan_id, &plan);
    if (read != 0)
        return read > 0 ? VCS_BADGE_ISSUE_UNKNOWN_PLAN
                        : VCS_BADGE_ISSUE_PLAN_CORRUPT;
    if (!belig_issue_policy_matches(&plan, policy, detail, detail_size))
        return VCS_BADGE_ISSUE_POLICY_MISMATCH;
    enum vcs_badge_issue_error err = belig_issue_validate(
        &plan, store, policy, index, ledger, detail, detail_size);
    if (err != VCS_BADGE_ISSUE_OK)
        return err;
    return belig_issue_persist(store, &plan, plan_id, sign, sign_ctx, out,
                               detail, detail_size);
}

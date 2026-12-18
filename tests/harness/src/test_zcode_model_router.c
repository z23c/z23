/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable checks for empirical advisory model routing. */
#include "vcs/zcode_model_router.h"

#include <stdio.h>
#include <string.h>

#define MR_CHECK(name_, expr_) do {                                         \
    if (expr_) {                                                            \
        printf("  zcode_model_router: %s... OK\n", (name_));               \
    } else {                                                                \
        printf("  zcode_model_router: %s... FAIL\n", (name_));             \
        failures++;                                                         \
    }                                                                       \
} while (0)

static struct vcs_zcode_router_obs mr_obs(
    const char *engine_id, const char *family,
    enum vcs_zcode_router_task_class task_class,
    enum vcs_zcode_effort_tier effort, bool accepted, bool first_attempt,
    uint64_t cost_micro_usd, uint64_t elapsed_ms)
{
    struct vcs_zcode_router_obs obs = {
        .engine_id = engine_id,
        .family = family,
        .task_class = task_class,
        .effort = effort,
        .accepted = accepted,
        .first_attempt = first_attempt,
        .cost_micro_usd = cost_micro_usd,
        .elapsed_ms = elapsed_ms,
    };
    return obs;
}

static struct vcs_zcode_router_request mr_request(
    enum vcs_zcode_router_selection selection,
    enum vcs_zcode_router_task_class task_class,
    enum vcs_zcode_effort_tier effort, uint64_t min_samples,
    const char *author_family)
{
    struct vcs_zcode_router_request request = {
        .selection = selection,
        .task_class = task_class,
        .effort = effort,
        .min_samples = min_samples,
        .author_family = author_family,
    };
    return request;
}

static bool mr_summary_flags(const struct vcs_zcode_router_summary *summary)
{
    return summary->advisory_only && !summary->may_execute &&
        !summary->may_accept && !summary->may_schedule;
}

static bool mr_recommendation_flags(
    const struct vcs_zcode_router_recommendation *recommendation)
{
    return recommendation->advisory_only && !recommendation->may_execute &&
        !recommendation->may_accept && !recommendation->may_schedule;
}

static bool mr_row_named(const struct vcs_zcode_router_summary_row *row,
                         const char *engine_id, const char *family)
{
    return strcmp(row->engine_id, engine_id) == 0 &&
        strcmp(row->family, family) == 0;
}

static bool mr_row_eq(const struct vcs_zcode_router_summary_row *a,
                      const struct vcs_zcode_router_summary_row *b)
{
    return strcmp(a->engine_id, b->engine_id) == 0 &&
        strcmp(a->family, b->family) == 0 && a->task_class == b->task_class &&
        a->effort == b->effort && a->sample_count == b->sample_count &&
        a->accepted_count == b->accepted_count &&
        a->first_attempt_count == b->first_attempt_count &&
        a->accept_rate_bp == b->accept_rate_bp &&
        a->cost_known_count == b->cost_known_count &&
        a->total_cost_micro_usd == b->total_cost_micro_usd &&
        a->mean_elapsed_ms == b->mean_elapsed_ms &&
        a->accepted_per_usd_x1000 == b->accepted_per_usd_x1000 &&
        a->cost_observed == b->cost_observed;
}

static bool assert_summary_eq(const struct vcs_zcode_router_summary *a,
                              const struct vcs_zcode_router_summary *b)
{
    if (a->group_count != b->group_count ||
        a->advisory_only != b->advisory_only ||
        a->may_execute != b->may_execute || a->may_accept != b->may_accept ||
        a->may_schedule != b->may_schedule)
        return false;
    for (size_t i = 0; i < a->group_count; i++) {
        if (!mr_row_eq(&a->rows[i], &b->rows[i]))
            return false;
    }
    return true;
}

static bool assert_rec_eq(const struct vcs_zcode_router_recommendation *a,
                          const struct vcs_zcode_router_recommendation *b)
{
    return a->selection == b->selection &&
        a->insufficient_evidence == b->insufficient_evidence &&
        mr_row_eq(&a->primary, &b->primary) &&
        mr_row_eq(&a->secondary, &b->secondary) &&
        a->advisory_only == b->advisory_only &&
        a->may_execute == b->may_execute && a->may_accept == b->may_accept &&
        a->may_schedule == b->may_schedule;
}

static bool mr_kimi_metrics(const struct vcs_zcode_router_summary_row *row)
{
    bool ok = row->sample_count == 3u && row->accepted_count == 2u &&
        row->first_attempt_count == 2u && row->accept_rate_bp == 6666u &&
        row->cost_known_count == 2u && row->total_cost_micro_usd == 3000u &&
        row->mean_elapsed_ms == 200u && row->cost_observed &&
        row->accepted_per_usd_x1000 == 666666u;
    if (!ok) {
        printf("    metrics: samples=%llu accepted=%llu first=%llu rate=%u "
               "priced=%llu cost=%llu elapsed=%llu ratio=%llu observed=%d\n",
               (unsigned long long)row->sample_count,
               (unsigned long long)row->accepted_count,
               (unsigned long long)row->first_attempt_count,
               row->accept_rate_bp,
               (unsigned long long)row->cost_known_count,
               (unsigned long long)row->total_cost_micro_usd,
               (unsigned long long)row->mean_elapsed_ms,
               (unsigned long long)row->accepted_per_usd_x1000,
               row->cost_observed ? 1 : 0);
    }
    return ok;
}

static int mr_test_aggregation(void)
{
    int failures = 0;
    const struct vcs_zcode_router_obs obs[] = {
        mr_obs("kimi-cli", "moonshot", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, false, true, 0u, 300u),
        mr_obs("glm", "zai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_MEDIUM, true, true, 4000u, 500u),
        mr_obs("kimi-cli", "moonshot", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, false, 2000u, 100u),
        mr_obs("kimi-cli", "moonshot", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 200u),
    };
    struct vcs_zcode_router_summary summary;
    enum vcs_zcode_router_error error =
        vcs_zcode_model_router_summarize(obs, 4u, &summary);
    MR_CHECK("aggregation-status-and-groups",
             error == VCS_ZCODE_ROUTER_OK && summary.group_count == 2u);
    MR_CHECK("aggregation-canonical-order",
             mr_row_named(&summary.rows[0], "glm", "zai") &&
                 mr_row_named(&summary.rows[1], "kimi-cli", "moonshot"));
    MR_CHECK("aggregation-exact-integer-metrics",
             mr_kimi_metrics(&summary.rows[1]));
    MR_CHECK("aggregation-advisory-flags", mr_summary_flags(&summary));

    error = vcs_zcode_model_router_summarize(NULL, 0u, &summary);
    MR_CHECK("empty-summary-is-honest",
             error == VCS_ZCODE_ROUTER_OK && summary.group_count == 0u &&
                 mr_summary_flags(&summary));
    return failures;
}

static size_t mr_permutation_fixture(struct vcs_zcode_router_obs obs[12])
{
    obs[0] = mr_obs("gpt-6.2-sol", "openai", VCS_ZCODE_ROUTER_TASK_C23_COMPLEX,
                    VCS_ZCODE_EFFORT_HIGH, true, true, 1000u, 300u);
    obs[1] = mr_obs("gpt-6.2-sol", "openai", VCS_ZCODE_ROUTER_TASK_C23_COMPLEX,
                    VCS_ZCODE_EFFORT_HIGH, false, false, 1000u, 500u);
    obs[2] = mr_obs("grok-cli-low", "xai", VCS_ZCODE_ROUTER_TASK_C23_COMPLEX,
                    VCS_ZCODE_EFFORT_HIGH, true, true, 400u, 200u);
    obs[3] = mr_obs("grok-cli-low", "xai", VCS_ZCODE_ROUTER_TASK_C23_COMPLEX,
                    VCS_ZCODE_EFFORT_HIGH, true, false, 600u, 400u);
    obs[4] = mr_obs("kimi-cli", "moonshot", VCS_ZCODE_ROUTER_TASK_C23_COMPLEX,
                    VCS_ZCODE_EFFORT_HIGH, true, true, 800u, 250u);
    obs[5] = mr_obs("kimi-cli", "moonshot", VCS_ZCODE_ROUTER_TASK_C23_COMPLEX,
                    VCS_ZCODE_EFFORT_HIGH, true, true, 1200u, 350u);
    obs[6] = mr_obs("gpt-luna", "openai", VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY,
                    VCS_ZCODE_EFFORT_HIGH, true, true, 1u, 1u);
    obs[7] = mr_obs("grok-cli-low", "xai", VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY,
                    VCS_ZCODE_EFFORT_HIGH, true, true, 500u, 100u);
    obs[8] = mr_obs("glm", "zai", VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY,
                    VCS_ZCODE_EFFORT_HIGH, true, false, 2000u, 150u);
    obs[9] = mr_obs("gpt-luna", "openai", VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
                    VCS_ZCODE_EFFORT_LOW, true, true, 500u, 80u);
    obs[10] = mr_obs("glm", "zai", VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
                     VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 90u);
    obs[11] = mr_obs("claude-haiku", "anthropic", VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
                     VCS_ZCODE_EFFORT_LOW, true, false, 2000u, 70u);
    return 12u;
}

static bool mr_permutation_recommendations_match(
    const struct vcs_zcode_router_obs *a, const struct vcs_zcode_router_obs *b,
    size_t count)
{
    const struct vcs_zcode_router_request requests[] = {
        mr_request(VCS_ZCODE_ROUTER_SELECT_BUILDER,
                   VCS_ZCODE_ROUTER_TASK_C23_COMPLEX, VCS_ZCODE_EFFORT_HIGH,
                   2u, NULL),
        mr_request(VCS_ZCODE_ROUTER_SELECT_REVIEWER,
                   VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY, VCS_ZCODE_EFFORT_HIGH,
                   1u, "openai"),
        mr_request(VCS_ZCODE_ROUTER_SELECT_PREDICTOR_PAIR,
                   VCS_ZCODE_ROUTER_TASK_KPI_PREDICT, VCS_ZCODE_EFFORT_HIGH,
                   1u, NULL),
    };
    for (size_t i = 0; i < sizeof(requests) / sizeof(requests[0]); i++) {
        struct vcs_zcode_router_recommendation out_a, out_b;
        enum vcs_zcode_router_error err_a =
            vcs_zcode_model_router_recommend(a, count, &requests[i], &out_a);
        enum vcs_zcode_router_error err_b =
            vcs_zcode_model_router_recommend(b, count, &requests[i], &out_b);
        if (err_a != VCS_ZCODE_ROUTER_OK || err_b != VCS_ZCODE_ROUTER_OK ||
            !assert_rec_eq(&out_a, &out_b))
            return false;
    }
    return true;
}

static int mr_test_permutation_invariance(void)
{
    int failures = 0;
    struct vcs_zcode_router_obs obs[12], reversed[12], rotated[12];
    size_t count = mr_permutation_fixture(obs);
    for (size_t i = 0; i < count; i++) {
        reversed[count - i - 1u] = obs[i];
        rotated[i] = obs[(i + 5u) % count];
    }
    struct vcs_zcode_router_summary summary_a, summary_b, summary_c;
    enum vcs_zcode_router_error err_a =
        vcs_zcode_model_router_summarize(obs, count, &summary_a);
    enum vcs_zcode_router_error err_b =
        vcs_zcode_model_router_summarize(reversed, count, &summary_b);
    enum vcs_zcode_router_error err_c =
        vcs_zcode_model_router_summarize(rotated, count, &summary_c);
    MR_CHECK("permutation-summary-fields-identical",
             err_a == VCS_ZCODE_ROUTER_OK && err_b == VCS_ZCODE_ROUTER_OK &&
                 assert_summary_eq(&summary_a, &summary_b));
    MR_CHECK("permutation-recommendations-fields-identical",
             mr_permutation_recommendations_match(obs, reversed, count));
    MR_CHECK("rotation-summary-fields-identical",
             err_c == VCS_ZCODE_ROUTER_OK &&
                 assert_summary_eq(&summary_a, &summary_c));
    MR_CHECK("rotation-recommendations-fields-identical",
             mr_permutation_recommendations_match(obs, rotated, count));
    return failures;
}

static int mr_test_unreported_cost(void)
{
    int failures = 0;
    const struct vcs_zcode_router_obs obs[] = {
        mr_obs("kimi-cli", "moonshot", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, 0u, 1u),
        mr_obs("glm", "zai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 100u),
        mr_obs("kimi-cli", "moonshot", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, false, 0u, 1u),
        mr_obs("glm", "zai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, false, false, 1000u, 300u),
    };
    struct vcs_zcode_router_summary summary;
    MR_CHECK("unknown-cost-summary-status",
             vcs_zcode_model_router_summarize(obs, 4u, &summary) ==
                 VCS_ZCODE_ROUTER_OK);
    MR_CHECK("unknown-cost-is-not-free-or-infinite",
             !summary.rows[1].cost_observed &&
                 summary.rows[1].cost_known_count == 0u &&
                 summary.rows[1].accepted_per_usd_x1000 == 0u);
    MR_CHECK("measured-cost-ratio-excludes-rejected-from-numerator",
             summary.rows[0].cost_observed &&
                 summary.rows[0].accepted_per_usd_x1000 == 500000u);

    const struct vcs_zcode_router_request request = mr_request(
        VCS_ZCODE_ROUTER_SELECT_BUILDER, VCS_ZCODE_ROUTER_TASK_C23_SMALL,
        VCS_ZCODE_EFFORT_LOW, 2u, NULL);
    struct vcs_zcode_router_recommendation recommendation;
    MR_CHECK("unknown-cost-builder-status",
             vcs_zcode_model_router_recommend(obs, 4u, &request,
                                               &recommendation) ==
                 VCS_ZCODE_ROUTER_OK);
    MR_CHECK("unknown-cost-never-beats-measured-low-cost",
             !recommendation.insufficient_evidence &&
                 mr_row_named(&recommendation.primary, "glm", "zai") &&
                 mr_recommendation_flags(&recommendation));
    return failures;
}

static int mr_test_cross_family_reviewer(void)
{
    int failures = 0;
    const struct vcs_zcode_router_obs obs[] = {
        mr_obs("gpt-6.2-sol", "openai", VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY,
               VCS_ZCODE_EFFORT_HIGH, true, true, 1u, 1u),
        mr_obs("gpt-luna", "openai", VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY,
               VCS_ZCODE_EFFORT_HIGH, true, true, 1u, 1u),
        mr_obs("kimi-cli", "moonshot", VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY,
               VCS_ZCODE_EFFORT_HIGH, true, true, 1000u, 100u),
        mr_obs("grok-cli-low", "xai", VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY,
               VCS_ZCODE_EFFORT_HIGH, true, true, 500u, 100u),
        mr_obs("glm", "zai", VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY,
               VCS_ZCODE_EFFORT_HIGH, true, true, 2000u, 100u),
    };
    const struct vcs_zcode_router_request request = mr_request(
        VCS_ZCODE_ROUTER_SELECT_REVIEWER, VCS_ZCODE_ROUTER_TASK_REVIEW_SECURITY,
        VCS_ZCODE_EFFORT_HIGH, 1u, "openai");
    struct vcs_zcode_router_recommendation recommendation;
    MR_CHECK("reviewer-status",
             vcs_zcode_model_router_recommend(obs, 5u, &request,
                                               &recommendation) ==
                 VCS_ZCODE_ROUTER_OK);
    MR_CHECK("reviewer-excludes-every-author-family-engine",
             !recommendation.insufficient_evidence &&
                 mr_row_named(&recommendation.primary, "grok-cli-low", "xai"));
    MR_CHECK("reviewer-advisory-flags",
             mr_recommendation_flags(&recommendation));

    MR_CHECK("same-family-only-reviewer-status",
             vcs_zcode_model_router_recommend(obs, 2u, &request,
                                               &recommendation) ==
                 VCS_ZCODE_ROUTER_OK);
    MR_CHECK("same-family-only-reviewer-abstains",
             recommendation.insufficient_evidence &&
                 recommendation.primary.engine_id[0] == '\0' &&
                 mr_recommendation_flags(&recommendation));
    return failures;
}

static int mr_test_predictor_pair(void)
{
    int failures = 0;
    const struct vcs_zcode_router_obs obs[] = {
        mr_obs("grok-cli-low", "xai", VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
               VCS_ZCODE_EFFORT_MEDIUM, true, true, 1u, 1u),
        mr_obs("claude-haiku", "anthropic", VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
               VCS_ZCODE_EFFORT_LOW, true, true, 2000u, 70u),
        mr_obs("glm", "zai", VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 90u),
        mr_obs("gpt-luna", "openai", VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
               VCS_ZCODE_EFFORT_LOW, true, true, 500u, 80u),
    };
    const struct vcs_zcode_router_request request = mr_request(
        VCS_ZCODE_ROUTER_SELECT_PREDICTOR_PAIR, VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
        VCS_ZCODE_EFFORT_XHIGH, 1u, NULL);
    struct vcs_zcode_router_recommendation recommendation;
    MR_CHECK("predictor-pair-status",
             vcs_zcode_model_router_recommend(obs, 4u, &request,
                                               &recommendation) ==
                 VCS_ZCODE_ROUTER_OK);
    MR_CHECK("predictor-pair-prefers-low-effort-low-cost",
             !recommendation.insufficient_evidence &&
                 mr_row_named(&recommendation.primary, "gpt-luna", "openai") &&
                 mr_row_named(&recommendation.secondary, "glm", "zai"));
    MR_CHECK("predictor-pair-distinct-families-and-flags",
             strcmp(recommendation.primary.family,
                    recommendation.secondary.family) != 0 &&
                 recommendation.primary.effort == VCS_ZCODE_EFFORT_LOW &&
                 recommendation.secondary.effort == VCS_ZCODE_EFFORT_LOW &&
                 mr_recommendation_flags(&recommendation));

    const struct vcs_zcode_router_obs one_family[] = {
        obs[1], obs[1],
    };
    MR_CHECK("one-family-pair-status",
             vcs_zcode_model_router_recommend(one_family, 2u, &request,
                                               &recommendation) ==
                 VCS_ZCODE_ROUTER_OK);
    MR_CHECK("one-family-pair-abstains-completely",
             recommendation.insufficient_evidence &&
                 recommendation.primary.engine_id[0] == '\0' &&
                 recommendation.secondary.engine_id[0] == '\0' &&
                 mr_recommendation_flags(&recommendation));

    /* Ranked a/X, a/Y, b/X. Locking a/X has no partner; a/Y with b/X does. */
    const struct vcs_zcode_router_obs blocked_best[] = {
        mr_obs("a", "X", VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 100u),
        mr_obs("a", "Y", VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 100u),
        mr_obs("b", "X", VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 100u),
    };
    const struct vcs_zcode_router_request blocked_request = mr_request(
        VCS_ZCODE_ROUTER_SELECT_PREDICTOR_PAIR, VCS_ZCODE_ROUTER_TASK_KPI_PREDICT,
        VCS_ZCODE_EFFORT_LOW, 1u, NULL);
    MR_CHECK("blocked-best-pair-status",
             vcs_zcode_model_router_recommend(blocked_best, 3u, &blocked_request,
                                               &recommendation) ==
                 VCS_ZCODE_ROUTER_OK);
    MR_CHECK("blocked-best-uses-later-distinct-pair",
             !recommendation.insufficient_evidence &&
                 mr_row_named(&recommendation.primary, "a", "Y") &&
                 mr_row_named(&recommendation.secondary, "b", "X") &&
                 mr_recommendation_flags(&recommendation));
    return failures;
}

static int mr_test_insufficient_evidence(void)
{
    int failures = 0;
    const struct vcs_zcode_router_obs obs =
        mr_obs("glm", "zai", VCS_ZCODE_ROUTER_TASK_AUDIT,
               VCS_ZCODE_EFFORT_LOW, true, true, 100u, 100u);
    const struct vcs_zcode_router_request request = mr_request(
        VCS_ZCODE_ROUTER_SELECT_BUILDER, VCS_ZCODE_ROUTER_TASK_AUDIT,
        VCS_ZCODE_EFFORT_LOW, 2u, NULL);
    struct vcs_zcode_router_recommendation recommendation;
    MR_CHECK("minimum-samples-status",
             vcs_zcode_model_router_recommend(&obs, 1u, &request,
                                               &recommendation) ==
                 VCS_ZCODE_ROUTER_OK);
    MR_CHECK("minimum-samples-honest-abstention",
             recommendation.insufficient_evidence &&
                 recommendation.primary.sample_count == 0u &&
                 mr_recommendation_flags(&recommendation));
    return failures;
}

static int mr_test_tie_breaks(void)
{
    int failures = 0;
    const struct vcs_zcode_router_request request = mr_request(
        VCS_ZCODE_ROUTER_SELECT_BUILDER, VCS_ZCODE_ROUTER_TASK_C23_SMALL,
        VCS_ZCODE_EFFORT_LOW, 1u, NULL);
    struct vcs_zcode_router_recommendation recommendation;
    const struct vcs_zcode_router_obs acceptance[] = {
        mr_obs("a", "xai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 100u),
        mr_obs("a", "xai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, false, false, 0u, 100u),
        mr_obs("b", "zai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 100u),
        mr_obs("b", "zai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, false, 0u, 100u),
    };
    (void)vcs_zcode_model_router_recommend(acceptance, 4u, &request,
                                            &recommendation);
    MR_CHECK("equal-ratio-breaks-tie-by-accept-rate",
             strcmp(recommendation.primary.engine_id, "b") == 0);

    const struct vcs_zcode_router_obs latency[] = {
        mr_obs("slow", "xai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 200u),
        mr_obs("fast", "zai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 100u),
    };
    (void)vcs_zcode_model_router_recommend(latency, 2u, &request,
                                            &recommendation);
    MR_CHECK("equal-ratio-and-acceptance-breaks-tie-by-latency",
             strcmp(recommendation.primary.engine_id, "fast") == 0);

    const struct vcs_zcode_router_obs canonical[] = {
        mr_obs("beta", "xai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 100u),
        mr_obs("alpha", "zai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, 1000u, 100u),
    };
    (void)vcs_zcode_model_router_recommend(canonical, 2u, &request,
                                            &recommendation);
    MR_CHECK("full-metric-tie-breaks-by-canonical-engine-id",
             strcmp(recommendation.primary.engine_id, "alpha") == 0);
    return failures;
}

static bool mr_invalid_observations_fail_closed(
    const struct vcs_zcode_router_obs *valid)
{
    struct vcs_zcode_router_obs invalid[4] = {*valid, *valid, *valid, *valid};
    invalid[0].engine_id = "";
    invalid[1].family = "";
    invalid[2].task_class = (enum vcs_zcode_router_task_class)99;
    invalid[3].effort = (enum vcs_zcode_effort_tier)-1;
    for (size_t i = 0; i < 4u; i++) {
        struct vcs_zcode_router_summary out, sentinel;
        memset(&out, 0x5A, sizeof(out));
        memset(&sentinel, 0x5A, sizeof(sentinel));
        if (vcs_zcode_model_router_summarize(&invalid[i], 1u, &out) !=
                VCS_ZCODE_ROUTER_INVALID ||
            memcmp(&out, &sentinel, sizeof(out)) != 0)
            return false;
    }
    return true;
}

static int mr_test_overflow_and_invalid(void)
{
    int failures = 0;
    struct vcs_zcode_router_obs obs[2] = {
        mr_obs("glm", "zai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, UINT64_MAX, 1u),
        obs[0],
    };
    obs[1].cost_micro_usd = 1u;
    struct vcs_zcode_router_summary summary, sentinel;
    memset(&summary, 0x5A, sizeof(summary));
    memset(&sentinel, 0x5A, sizeof(sentinel));
    MR_CHECK("uint64-max-cost-addition-overflow-fails-closed",
             vcs_zcode_model_router_summarize(obs, 2u, &summary) ==
                 VCS_ZCODE_ROUTER_OVERFLOW &&
                 memcmp(&summary, &sentinel, sizeof(summary)) == 0);
    struct vcs_zcode_router_obs elapsed[2] = {
        mr_obs("glm", "zai", VCS_ZCODE_ROUTER_TASK_C23_SMALL,
               VCS_ZCODE_EFFORT_LOW, true, true, 1u, UINT64_MAX),
        elapsed[0],
    };
    elapsed[1].elapsed_ms = 1u;
    memset(&summary, 0x5A, sizeof(summary));
    memset(&sentinel, 0x5A, sizeof(sentinel));
    MR_CHECK("uint64-max-elapsed-addition-overflow-fails-closed",
             vcs_zcode_model_router_summarize(elapsed, 2u, &summary) ==
                 VCS_ZCODE_ROUTER_OVERFLOW &&
                 memcmp(&summary, &sentinel, sizeof(summary)) == 0);
    MR_CHECK("single-uint64-max-cost-remains-exact",
             vcs_zcode_model_router_summarize(obs, 1u, &summary) ==
                 VCS_ZCODE_ROUTER_OK &&
                 summary.rows[0].total_cost_micro_usd == UINT64_MAX);
    MR_CHECK("empty-ids-and-invalid-enums-fail-closed",
             mr_invalid_observations_fail_closed(&obs[0]));

    memset(&summary, 0x5A, sizeof(summary));
    memset(&sentinel, 0x5A, sizeof(sentinel));
    MR_CHECK("observation-capacity-fails-closed",
             vcs_zcode_model_router_summarize(
                 obs, VCS_ZCODE_ROUTER_MAX_OBSERVATIONS + 1u, &summary) ==
                 VCS_ZCODE_ROUTER_CAPACITY &&
                 memcmp(&summary, &sentinel, sizeof(summary)) == 0);
    MR_CHECK("null-arguments-refuse",
             vcs_zcode_model_router_summarize(obs, 1u, NULL) ==
                 VCS_ZCODE_ROUTER_NULL &&
                 vcs_zcode_model_router_summarize(NULL, 1u, &summary) ==
                     VCS_ZCODE_ROUTER_NULL);
    return failures;
}

static int mr_test_aliasing(void)
{
    int failures = 0;
    struct vcs_zcode_router_summary summary;
    memset(&summary, 0, sizeof(summary));
    summary.group_count = 1u;
    memcpy(summary.rows[0].engine_id, "glm", 4u);
    memcpy(summary.rows[0].family, "zai", 4u);
    struct vcs_zcode_router_summary summary_sentinel;
    memcpy(&summary_sentinel, &summary, sizeof(summary_sentinel));
    const struct vcs_zcode_router_obs summary_obs = mr_obs(
        summary.rows[0].engine_id, summary.rows[0].family,
        VCS_ZCODE_ROUTER_TASK_C23_SMALL, VCS_ZCODE_EFFORT_LOW, true, true,
        100u, 100u);
    MR_CHECK("summary-obs-output-alias-leaves-bytes-untouched",
             vcs_zcode_model_router_summarize(&summary_obs, 1u, &summary) ==
                 VCS_ZCODE_ROUTER_ALIAS &&
                 assert_summary_eq(&summary, &summary_sentinel));

    struct vcs_zcode_router_recommendation recommendation;
    memset(&recommendation, 0, sizeof(recommendation));
    memcpy(recommendation.primary.engine_id, "glm", 4u);
    memcpy(recommendation.primary.family, "zai", 4u);
    struct vcs_zcode_router_recommendation recommendation_sentinel;
    memcpy(&recommendation_sentinel, &recommendation,
           sizeof(recommendation_sentinel));
    const struct vcs_zcode_router_obs recommendation_obs = mr_obs(
        recommendation.primary.engine_id, recommendation.primary.family,
        VCS_ZCODE_ROUTER_TASK_C23_SMALL, VCS_ZCODE_EFFORT_LOW, true, true,
        100u, 100u);
    const struct vcs_zcode_router_request request = mr_request(
        VCS_ZCODE_ROUTER_SELECT_BUILDER, VCS_ZCODE_ROUTER_TASK_C23_SMALL,
        VCS_ZCODE_EFFORT_LOW, 1u, NULL);
    MR_CHECK("recommendation-obs-output-alias-leaves-bytes-untouched",
             vcs_zcode_model_router_recommend(&recommendation_obs, 1u,
                                               &request, &recommendation) ==
                 VCS_ZCODE_ROUTER_ALIAS &&
                 assert_rec_eq(&recommendation, &recommendation_sentinel));
    return failures;
}

int test_zcode_model_router(void)
{
    int failures = 0;
    failures += mr_test_aggregation();
    failures += mr_test_permutation_invariance();
    failures += mr_test_unreported_cost();
    failures += mr_test_cross_family_reviewer();
    failures += mr_test_predictor_pair();
    failures += mr_test_insufficient_evidence();
    failures += mr_test_tie_breaks();
    failures += mr_test_overflow_and_invalid();
    failures += mr_test_aliasing();
    return failures;
}

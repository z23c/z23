/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: registered public boundary tests for experience compilation. */
#include "services/experience_compilation_service.h"

#include <stdio.h>
#include <string.h>

#define EC_CHECK(name_, expression_) do {                              \
    if (expression_) {                                                 \
        printf("  experience_compilation: %s... OK\n", (name_));    \
    } else {                                                           \
        printf("  experience_compilation: %s... FAIL\n", (name_));  \
        failures++;                                                    \
    }                                                                  \
} while (0)

static int ec_test_reuse_roots(void)
{
    int failures = 0;
    uint8_t r1[32], r2[32], r3[32];
    EC_CHECK("rule-root-deterministic-and-sensitive",
             zcl_experience_rule_root("Verify CAS read-only.", 21, r1) &&
             zcl_experience_rule_root("Verify CAS read-only.", 21, r2) &&
             zcl_experience_rule_root("Verify CAS read-only!", 21, r3) &&
             memcmp(r1, r2, 32) == 0 && memcmp(r1, r3, 32) != 0 &&
             !zcl_experience_rule_root("", 0, r1) &&
             !zcl_experience_rule_root(NULL, 5, r1));

    const char *ap_ab[2] = {"engine/a.c", "tools/b.c"};
    const char *ap_ba[2] = {"tools/b.c", "engine/a.c"};
    const char *ap_dup[2] = {"engine/a.c", "engine/a.c"};
    const char *ap_other[2] = {"engine/a.c", "tools/c.c"};
    uint8_t a1[32], a2[32], a3[32];
    EC_CHECK("applicability-root-canonical-order-independent",
             zcl_experience_applicability_root(ap_ab, 2, a1) &&
             zcl_experience_applicability_root(ap_ba, 2, a2) &&
             zcl_experience_applicability_root(ap_other, 2, a3) &&
             memcmp(a1, a2, 32) == 0 && memcmp(a1, a3, 32) != 0 &&
             !zcl_experience_applicability_root(ap_dup, 2, a1) &&
             !zcl_experience_applicability_root(ap_ab, 0, a1) &&
             !zcl_experience_applicability_root(NULL, 1, a1));
    return failures;
}

static int ec_test_reuse_boundaries(void)
{
    int failures = ec_test_reuse_roots();
    const char *ap_ab[2] = {"engine/a.c", "tools/b.c"};
    struct zcl_experience_reuse_view_v1 view, zero_view = {0};
    struct zcl_experience_reuse_qualification_v1 empty_qual = {0};
    uint8_t signer[32];
    memset(signer, 0x11, sizeof(signer));
    memset(&view, 0xa5, sizeof(view));
    EC_CHECK("reuse-read-missing-workspace-unavailable-and-zeros-view",
             zcl_experience_reuse_read("", "Rule", ap_ab, 2, signer,
                                       &empty_qual, 1700000000, &view) ==
                 ZCL_EXPERIENCE_REUSE_UNAVAILABLE &&
             memcmp(&view, &zero_view, sizeof(view)) == 0);

    memset(&view, 0xa5, sizeof(view));
    EC_CHECK("reuse-read-invalid-shape-ineligible-and-zeros-view",
             zcl_experience_reuse_read("/nonexistent/z23-ws", "Rule", ap_ab, 2,
                                       signer, &empty_qual, 1700000000,
                                       &view) ==
                 ZCL_EXPERIENCE_REUSE_INELIGIBLE &&
             memcmp(&view, &zero_view, sizeof(view)) == 0);

    union {
        struct zcl_experience_reuse_qualification_v1 qual;
        struct zcl_experience_reuse_view_v1 view;
    } reuse_alias = {0};
    reuse_alias.qual.heuristic_root[0] = 0x5a;
    struct zcl_experience_reuse_qualification_v1 qual_before = reuse_alias.qual;
    EC_CHECK("reuse-read-alias-refuses-without-write",
             zcl_experience_reuse_read("/nonexistent/z23-ws", "Rule", ap_ab, 2,
                                       signer, &reuse_alias.qual, 1700000000,
                                       &reuse_alias.view) ==
                 ZCL_EXPERIENCE_REUSE_INELIGIBLE &&
             memcmp(&reuse_alias.qual, &qual_before, sizeof(qual_before)) == 0);
    return failures;
}

static int ec_test_pilot_boundaries(void)
{
    int failures = 0;
    struct vcs_zcode_forecast_pilot_report_v1 pilot_out, pilot_zero = {0};
    memset(&pilot_out, 0xa5, sizeof(pilot_out));
    bool null_ok = zcl_experience_pilot_measure(NULL, &pilot_out) ==
        ZCL_EXPERIENCE_COMPILATION_NULL &&
        memcmp(&pilot_out, &pilot_zero, sizeof(pilot_out)) == 0 &&
        zcl_experience_pilot_measure(NULL, NULL) ==
        ZCL_EXPERIENCE_COMPILATION_NULL;
    EC_CHECK("pilot-null-input-zeros-output", null_ok);

    union {
        struct zcl_experience_pilot_v1 pilot;
        struct vcs_zcode_forecast_pilot_report_v1 report;
    } pilot_alias = {0};
    pilot_alias.pilot.preregistration_root[0] = 0x5c;
    struct zcl_experience_pilot_v1 pilot_before = pilot_alias.pilot;
    bool alias_ok = zcl_experience_pilot_measure(&pilot_alias.pilot,
                                                 &pilot_alias.report) ==
        ZCL_EXPERIENCE_COMPILATION_ALIAS &&
        memcmp(&pilot_alias.pilot, &pilot_before, sizeof(pilot_before)) == 0;
    EC_CHECK("pilot-output-alias-refuses-without-write", alias_ok);

    static const struct zcl_experience_pilot_question_v1
        dummy_qs[VCS_ZCODE_FORECAST_PILOT_MAX_QUESTIONS + 1u];
    struct zcl_experience_pilot_v1 bad_pilot = {
        .questions = dummy_qs,
        .question_count = 0,
    };
    memset(bad_pilot.preregistration_root, 0x33, 32);
    memset(&pilot_out, 0xa5, sizeof(pilot_out));
    bool zero_cnt = zcl_experience_pilot_measure(&bad_pilot, &pilot_out) ==
        ZCL_EXPERIENCE_COMPILATION_PILOT &&
        memcmp(&pilot_out, &pilot_zero, sizeof(pilot_out)) == 0;
    EC_CHECK("pilot-zero-count-refuses-and-zeros-output", zero_cnt);

    bad_pilot.question_count = VCS_ZCODE_FORECAST_PILOT_MAX_QUESTIONS + 1u;
    memset(&pilot_out, 0xa5, sizeof(pilot_out));
    bool over_cap = zcl_experience_pilot_measure(&bad_pilot, &pilot_out) ==
        ZCL_EXPERIENCE_COMPILATION_PILOT &&
        memcmp(&pilot_out, &pilot_zero, sizeof(pilot_out)) == 0;
    EC_CHECK("pilot-over-cap-refuses-and-zeros-output", over_cap);

    bad_pilot.question_count = 1u;
    memset(bad_pilot.preregistration_root, 0, 32);
    memset(&pilot_out, 0xa5, sizeof(pilot_out));
    bool zero_prereg = zcl_experience_pilot_measure(&bad_pilot, &pilot_out) ==
        ZCL_EXPERIENCE_COMPILATION_PILOT &&
        memcmp(&pilot_out, &pilot_zero, sizeof(pilot_out)) == 0;
    EC_CHECK("pilot-zero-prereg-refuses-and-zeros-output", zero_prereg);

    memset(bad_pilot.preregistration_root, 0x33, 32);
    memset(&pilot_out, 0xa5, sizeof(pilot_out));
    bool null_ep = zcl_experience_pilot_measure(&bad_pilot, &pilot_out) ==
        ZCL_EXPERIENCE_COMPILATION_NULL &&
        memcmp(&pilot_out, &pilot_zero, sizeof(pilot_out)) == 0;
    EC_CHECK("pilot-null-episode-refuses-and-zeros-output", null_ep);

    union {
        struct zcl_experience_pilot_question_v1 q[65];
        struct {
            uint8_t prefix[64u * sizeof(struct zcl_experience_pilot_question_v1)];
            struct vcs_zcode_forecast_pilot_report_v1 rep;
        } tail;
    } overcap;
    struct vcs_zcode_forecast_pilot_report_v1 sentinel;
    memset(&overcap, 0, sizeof(overcap));
    memset(&sentinel, 0x5c, sizeof(sentinel));
    overcap.tail.rep = sentinel;
    struct zcl_experience_pilot_v1 oc_pilot = {
        .questions = overcap.q,
        .question_count = 65u,
    };
    memset(oc_pilot.preregistration_root, 0x33, 32);
    bool oc_alias = zcl_experience_pilot_measure(&oc_pilot,
                                                 &overcap.tail.rep) ==
        ZCL_EXPERIENCE_COMPILATION_ALIAS &&
        memcmp(&overcap.tail.rep, &sentinel, sizeof(sentinel)) == 0;
    EC_CHECK("pilot-overcap-tail-alias-refuses-without-write", oc_alias);
    return failures;
}

int test_experience_compilation(void)
{
    int failures = 0;
    struct zcl_experience_compilation_v1 output;
    struct zcl_experience_compilation_v1 zero = {0};
    memset(&output, 0xa5, sizeof(output));
    enum zcl_experience_compilation_error null_error =
        zcl_experience_compile(NULL, &output);
    EC_CHECK("null-episode-zeros-output",
             null_error == ZCL_EXPERIENCE_COMPILATION_NULL &&
             memcmp(&output, &zero, sizeof(output)) == 0);

    union {
        struct zcl_experience_episode_v1 episode;
        struct zcl_experience_compilation_v1 output;
    } aliased = {0};
    struct zcl_experience_episode_v1 before = aliased.episode;
    enum zcl_experience_compilation_error alias_error =
        zcl_experience_compile(&aliased.episode, &aliased.output);
    EC_CHECK("episode-output-alias-refuses-without-write",
             alias_error == ZCL_EXPERIENCE_COMPILATION_ALIAS &&
             memcmp(&aliased.episode, &before, sizeof(before)) == 0);

    char unbounded_workspace[4098];
    memset(unbounded_workspace, 'x', sizeof(unbounded_workspace));
    unbounded_workspace[sizeof(unbounded_workspace) - 1u] = '\0';
    struct zcl_experience_episode_v1 unbounded = {
        .workspace = unbounded_workspace,
    };
    memset(&output, 0xa5, sizeof(output));
    EC_CHECK("unbounded-workspace-refuses-before-input-dereference",
             zcl_experience_compile(&unbounded, &output) ==
                 ZCL_EXPERIENCE_COMPILATION_NULL &&
             memcmp(&output, &zero, sizeof(output)) == 0);
    EC_CHECK("public-error-contract-is-total",
             strcmp(zcl_experience_compilation_error_string(
                        ZCL_EXPERIENCE_COMPILATION_OK), "ok") == 0 &&
             strcmp(zcl_experience_compilation_error_string(
                        ZCL_EXPERIENCE_COMPILATION_ALIAS),
                    "input-output-alias") == 0 &&
             strcmp(zcl_experience_compilation_error_string(
                        ZCL_EXPERIENCE_COMPILATION_REPLICATION),
                    "replication-acceptance-invalid") == 0 &&
             strcmp(zcl_experience_compilation_error_string(
                        ZCL_EXPERIENCE_COMPILATION_PILOT),
                    "pilot-binding-invalid") == 0 &&
             strcmp(zcl_experience_compilation_error_string(
                        ZCL_EXPERIENCE_COMPILATION_OVERFLOW),
                    "arithmetic-overflow") == 0 &&
             strcmp(zcl_experience_compilation_error_string(
                        (enum zcl_experience_compilation_error)255),
                    "unknown") == 0);
    failures += ec_test_reuse_boundaries();
    failures += ec_test_pilot_boundaries();
    return failures;
}

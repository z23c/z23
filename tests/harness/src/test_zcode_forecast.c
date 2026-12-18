/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Passive advisory zcl.forecast.v1 CAS & integer calibration tests. */
#include "vcs/zcode_forecast.h"
#include "vcs/vcs_object.h"
#include "test/test_core.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fc_check(const char *name, bool ok)
{
    printf("  zcode_forecast: %s... %s\n", name, ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static bool fc_advisory_flags_ok(bool advisory_only, bool may_execute,
                                 bool may_accept, bool may_schedule)
{
    return advisory_only && !may_execute && !may_accept && !may_schedule;
}

static void fc_fill_valid(struct vcs_zcode_forecast_v1 *f, uint8_t tag,
                          uint16_t prob_bp, int64_t created_unix,
                          int64_t horizon_unix)
{
    vcs_zcode_forecast_init(f);
    f->subject_kind = VCS_ZCODE_FORECAST_SUBJECT_BUILD_GATE;
    f->forecast_kind = VCS_ZCODE_FORECAST_BINARY_OUTCOME;
    f->target_story_step = 5u;
    f->prob_bp = prob_bp;
    f->created_unix = created_unix;
    f->horizon_unix = horizon_unix;
    memset(f->subject_root, tag, 32);
    memset(f->focus_root, (uint8_t)(tag + 1u), 32);
    memset(f->story_graph_root, (uint8_t)(tag + 2u), 32);
    memset(f->attention_bid_root, (uint8_t)(tag + 3u), 32);
    memset(f->resolved_basis_root, (uint8_t)(tag + 4u), 32);
    memcpy(f->predictor_id, "agent:neon/host-1", 17);
    (void)vcs_zcode_forecast_set_rationale(
        f, "Cold proof expected green on attempt 1");
}

static void fc_fill_outcome(struct vcs_zcode_forecast_outcome_v1 *o,
                            const struct vcs_zcode_forecast_v1 *f,
                            uint8_t outcome_state, int64_t resolved_unix,
                            uint8_t ev_tag)
{
    memset(o, 0, sizeof(*o));
    (void)vcs_zcode_forecast_root(f, o->forecast_root);
    memcpy(o->subject_root, f->subject_root, 32);
    memcpy(o->resolved_basis_root, f->resolved_basis_root, 32);
    memset(o->evidence_root, ev_tag, 32);
    o->resolved_unix = resolved_unix;
    o->outcome = outcome_state;
}

static bool fc_equal_fields(const struct vcs_zcode_forecast_v1 *a,
                            const struct vcs_zcode_forecast_v1 *b)
{
    unsigned eq = 1u;
    eq &= (unsigned)(a->schema_version == b->schema_version);
    eq &= (unsigned)(a->subject_kind == b->subject_kind);
    eq &= (unsigned)(a->forecast_kind == b->forecast_kind);
    eq &= (unsigned)(a->target_story_step == b->target_story_step);
    eq &= (unsigned)(a->prob_bp == b->prob_bp);
    eq &= (unsigned)(a->created_unix == b->created_unix);
    eq &= (unsigned)(a->horizon_unix == b->horizon_unix);
    eq &= (unsigned)(memcmp(a->subject_root, b->subject_root, 32) == 0);
    eq &= (unsigned)(memcmp(a->resolved_basis_root,
                            b->resolved_basis_root, 32) == 0);
    eq &= (unsigned)(memcmp(a->rationale_digest,
                            b->rationale_digest, 32) == 0);
    eq &= (unsigned)(strcmp(a->predictor_id, b->predictor_id) == 0);
    eq &= (unsigned)(strcmp(a->rationale, b->rationale) == 0);
    return eq != 0u;
}

static int fc_test_wire_roundtrip(void)
{
    int failures = 0;
    struct vcs_zcode_forecast_v1 f, decoded;
    fc_fill_valid(&f, 0x11, 7500u, 1700000100, 1700003600);

    uint8_t wire1[VCS_ZCODE_FORECAST_WIRE_BYTES];
    uint8_t wire2[VCS_ZCODE_FORECAST_WIRE_BYTES];
    uint8_t root1[32], root2[32];

    failures += fc_check("init-advisory-guard",
        fc_advisory_flags_ok(f.advisory_only, f.may_execute,
                             f.may_accept, f.may_schedule));
    failures += fc_check("serialize-ok",
        vcs_zcode_forecast_serialize(&f, wire1) == VCS_ZCODE_FORECAST_OK);
    failures += fc_check("parse-ok",
        vcs_zcode_forecast_parse(wire1, sizeof(wire1), &decoded) ==
            VCS_ZCODE_FORECAST_OK);
    failures += fc_check("decoded-advisory-guard",
        fc_advisory_flags_ok(decoded.advisory_only, decoded.may_execute,
                             decoded.may_accept, decoded.may_schedule));
    failures += fc_check("decoded-fields-exact", fc_equal_fields(&f, &decoded));

    bool reser_ok = vcs_zcode_forecast_serialize(&decoded, wire2) ==
            VCS_ZCODE_FORECAST_OK &&
        memcmp(wire1, wire2, sizeof(wire1)) == 0;
    failures += fc_check("reserialize-byte-identical", reser_ok);

    bool roots_ok = vcs_zcode_forecast_root(&f, root1) ==
            VCS_ZCODE_FORECAST_OK &&
        vcs_zcode_forecast_root(&decoded, root2) == VCS_ZCODE_FORECAST_OK &&
        memcmp(root1, root2, 32) == 0;
    failures += fc_check("root-deterministic-across-roundtrip", roots_ok);
    return failures;
}

static int fc_test_cas_store_load(void)
{
    int failures = 0;
    struct vcs_zcode_forecast_v1 f, loaded, f2;
    fc_fill_valid(&f, 0x11, 7500u, 1700000100, 1700003600);

    uint8_t root1[32], stored_root[32], again_root[32], loaded_root[32];
    (void)vcs_zcode_forecast_root(&f, root1);

    char ws[512];
    test_make_tmpdir(ws, sizeof(ws), "zcode_forecast_cas", "store");

    bool store_ok = vcs_zcode_forecast_store(ws, &f, stored_root) ==
            VCS_ZCODE_FORECAST_OK &&
        memcmp(stored_root, root1, 32) == 0;
    failures += fc_check("cas-store-ok", store_ok);

    bool idem_ok = vcs_zcode_forecast_store(ws, &f, again_root) ==
            VCS_ZCODE_FORECAST_OK &&
        memcmp(again_root, root1, 32) == 0;
    failures += fc_check("cas-store-idempotent", idem_ok);

    bool load_ok = vcs_zcode_forecast_load(ws, stored_root, &loaded) ==
            VCS_ZCODE_FORECAST_OK &&
        vcs_zcode_forecast_root(&loaded, loaded_root) ==
            VCS_ZCODE_FORECAST_OK &&
        memcmp(loaded_root, root1, 32) == 0 &&
        fc_advisory_flags_ok(loaded.advisory_only, loaded.may_execute,
                             loaded.may_accept, loaded.may_schedule);
    failures += fc_check("cas-load-ok", load_ok);

    f2 = f;
    f2.prob_bp = 2500u;
    uint8_t f2_wire[VCS_ZCODE_FORECAST_WIRE_BYTES];
    uint8_t fake_addr[32], missing_root[32];
    memset(fake_addr, 0xee, 32);
    memset(missing_root, 0xdd, 32);
    bool tamper_rej = vcs_zcode_forecast_serialize(&f2, f2_wire) ==
            VCS_ZCODE_FORECAST_OK &&
        vcs_object_put_addressed(ws, fake_addr, f2_wire, sizeof(f2_wire)) &&
        vcs_zcode_forecast_load(ws, fake_addr, &loaded) ==
            VCS_ZCODE_FORECAST_BINDING;
    failures += fc_check("cas-tampered-address-rejected", tamper_rej);
    failures += fc_check("cas-missing-rejected",
        vcs_zcode_forecast_load(ws, missing_root, &loaded) ==
            VCS_ZCODE_FORECAST_CAS);

    (void)test_rm_rf_recursive(ws);
    return failures;
}

struct fc_golden_row {
    const char *label;
    uint16_t prob_bp;
    bool outcome_true;
    uint64_t expected_brier_e8;
    uint32_t expected_log_mnat;
};

static int fc_test_scoring_golden(void)
{
    static const struct fc_golden_row rows[] = {
        {"perfect-true", 10000u, true, UINT64_C(0), 0u},
        {"perfect-false", 0u, false, UINT64_C(0), 0u},
        {"coinflip-true", 5000u, true, UINT64_C(25000000), 693u},
        {"coinflip-false", 5000u, false, UINT64_C(25000000), 693u},
        {"worst-true", 0u, true, UINT64_C(100000000), 9210u},
        {"worst-false", 10000u, false, UINT64_C(100000000), 9210u},
        {"golden-80pct-true", 8000u, true, UINT64_C(4000000), 223u},
        {"golden-80pct-false", 8000u, false, UINT64_C(64000000), 1609u},
        {"golden-25pct-true", 2500u, true, UINT64_C(56250000), 1386u},
        {"golden-10pct-true", 1000u, true, UINT64_C(81000000), 2303u},
        {"golden-1pct-true", 100u, true, UINT64_C(98010000), 4605u},
        {"golden-0.1pct-true", 10u, true, UINT64_C(99800100), 6908u},
        {"golden-1bp-true", 1u, true, UINT64_C(99980001), 9210u},
        {"golden-9999bp-true", 9999u, true, UINT64_C(1), 0u},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        uint64_t b = 999u;
        uint32_t l = 999u;
        bool ok = vcs_zcode_forecast_brier_e8(
                rows[i].prob_bp, rows[i].outcome_true, &b) ==
                VCS_ZCODE_FORECAST_OK &&
            b == rows[i].expected_brier_e8 &&
            vcs_zcode_forecast_log_loss_mnat(
                rows[i].prob_bp, rows[i].outcome_true, &l) ==
                VCS_ZCODE_FORECAST_OK &&
            l == rows[i].expected_log_mnat;
        failures += fc_check(rows[i].label, ok);
    }
    return failures;
}

static int fc_test_scoring_sweep(void)
{
    int failures = 0;
    bool sym_ok = true;
    bool mono_ok = true;
    uint64_t prev_brier = UINT64_MAX;
    uint32_t prev_log = UINT32_MAX;
    for (uint16_t p = 0; p <= VCS_ZCODE_FORECAST_PROB_BP_MAX; p++) {
        uint16_t q = (uint16_t)(VCS_ZCODE_FORECAST_PROB_BP_MAX - p);
        uint64_t bt = 0, bf = 0;
        uint32_t lt = 0, lf = 0;
        unsigned ok = 1u;
        ok &= (unsigned)(vcs_zcode_forecast_brier_e8(p, true, &bt) ==
                         VCS_ZCODE_FORECAST_OK);
        ok &= (unsigned)(vcs_zcode_forecast_brier_e8(q, false, &bf) ==
                         VCS_ZCODE_FORECAST_OK);
        ok &= (unsigned)(vcs_zcode_forecast_log_loss_mnat(p, true, &lt) ==
                         VCS_ZCODE_FORECAST_OK);
        ok &= (unsigned)(vcs_zcode_forecast_log_loss_mnat(q, false, &lf) ==
                         VCS_ZCODE_FORECAST_OK);
        if (!ok || bt != bf || lt != lf) sym_ok = false;
        if (bt > prev_brier || lt > prev_log) mono_ok = false;
        prev_brier = bt;
        prev_log = lt;
    }
    uint64_t b = 0;
    uint32_t l = 0;
    failures += fc_check("exhaustive-symmetry-0-to-10000", sym_ok);
    failures += fc_check("exhaustive-monotonicity-0-to-10000", mono_ok);
    failures += fc_check("out-of-range-brier-rejected",
        vcs_zcode_forecast_brier_e8(10001u, true, &b) ==
            VCS_ZCODE_FORECAST_PROB_RANGE);
    failures += fc_check("out-of-range-log-rejected",
        vcs_zcode_forecast_log_loss_mnat(10001u, false, &l) ==
            VCS_ZCODE_FORECAST_PROB_RANGE);
    return failures;
}

static int fc_test_temporal_and_perfect_calibration(void)
{
    int failures = 0;
    struct vcs_zcode_forecast_v1 f_ok;
    fc_fill_valid(&f_ok, 0x20, 8000u, 1000, 2000);

    failures += fc_check("temporal-ex-ante-start-ok",
        vcs_zcode_forecast_check_temporal(&f_ok, 1001) ==
            VCS_ZCODE_FORECAST_OK);
    failures += fc_check("temporal-ex-ante-horizon-ok",
        vcs_zcode_forecast_check_temporal(&f_ok, 2000) ==
            VCS_ZCODE_FORECAST_OK);
    failures += fc_check("temporal-post-hoc-equal-rejected",
        vcs_zcode_forecast_check_temporal(&f_ok, 1000) ==
            VCS_ZCODE_FORECAST_POST_HOC);
    failures += fc_check("temporal-post-hoc-before-rejected",
        vcs_zcode_forecast_check_temporal(&f_ok, 999) ==
            VCS_ZCODE_FORECAST_POST_HOC);
    failures += fc_check("temporal-expired-rejected",
        vcs_zcode_forecast_check_temporal(&f_ok, 2001) ==
            VCS_ZCODE_FORECAST_EXPIRED);

    struct vcs_zcode_forecast_v1 perf_f[5];
    struct vcs_zcode_forecast_outcome_v1 perf_o[5];
    for (size_t i = 0; i < 4; i++) {
        fc_fill_valid(&perf_f[i], (uint8_t)(0x30u + i), 7500u, 1000, 2000);
        uint8_t st = i < 3 ? VCS_ZCODE_FORECAST_OUTCOME_TRUE
                           : VCS_ZCODE_FORECAST_OUTCOME_FALSE;
        fc_fill_outcome(&perf_o[i], &perf_f[i], st, 1500,
                        (uint8_t)(0x70u + i));
    }
    fc_fill_valid(&perf_f[4], 0x35u, 10000u, 1000, 2000);
    fc_fill_outcome(&perf_o[4], &perf_f[4], VCS_ZCODE_FORECAST_OUTCOME_TRUE,
                    1500, 0x75u);

    struct vcs_zcode_forecast_calibration_v1 cal;
    failures += fc_check("perfect-calibration-ok",
        vcs_zcode_forecast_calibrate(perf_f, perf_o, 5, &cal) ==
            VCS_ZCODE_FORECAST_OK);
    failures += fc_check("perfect-calibration-advisory-guard",
        fc_advisory_flags_ok(cal.advisory_only, cal.may_execute,
                             cal.may_accept, cal.may_schedule));

    unsigned b_ok = 1u;
    b_ok &= (unsigned)(cal.scored_count == 5u);
    b_ok &= (unsigned)(cal.ece_bp == 0u);
    b_ok &= (unsigned)(cal.buckets[7].count == 4u);
    b_ok &= (unsigned)(cal.buckets[7].sum_prob_bp == 30000u);
    b_ok &= (unsigned)(cal.buckets[7].sum_outcomes == 3u);
    b_ok &= (unsigned)(cal.buckets[7].mean_prob_bp == 7500u);
    b_ok &= (unsigned)(cal.buckets[7].empirical_rate_bp == 7500u);
    b_ok &= (unsigned)(cal.buckets[9].count == 1u);
    b_ok &= (unsigned)(cal.buckets[9].mean_brier_e8 == 0u);
    b_ok &= (unsigned)(cal.buckets[9].mean_log_mnat == 0u);
    failures += fc_check("perfect-calibration-ece-zero", b_ok != 0u);
    return failures;
}

static int fc_test_post_hoc_exclusion_and_ece(void)
{
    int failures = 0;
    struct vcs_zcode_forecast_v1 mix_f[8];
    struct vcs_zcode_forecast_outcome_v1 mix_o[8];
    for (size_t i = 0; i < 2; i++) {
        fc_fill_valid(&mix_f[i], (uint8_t)(0x40u + i), 2000u, 1000, 2000);
        fc_fill_outcome(&mix_o[i], &mix_f[i], VCS_ZCODE_FORECAST_OUTCOME_FALSE,
                        1500, (uint8_t)(0x80u + i));
    }
    for (size_t i = 2; i < 4; i++) {
        fc_fill_valid(&mix_f[i], (uint8_t)(0x40u + i), 8000u, 1000, 2000);
        fc_fill_outcome(&mix_o[i], &mix_f[i], VCS_ZCODE_FORECAST_OUTCOME_TRUE,
                        1500, (uint8_t)(0x80u + i));
    }
    fc_fill_valid(&mix_f[4], 0x44u, 10000u, 1500, 2000);
    fc_fill_outcome(&mix_o[4], &mix_f[4], VCS_ZCODE_FORECAST_OUTCOME_TRUE,
                    1500, 0x84u);
    fc_fill_valid(&mix_f[5], 0x45u, 10000u, 1600, 2000);
    fc_fill_outcome(&mix_o[5], &mix_f[5], VCS_ZCODE_FORECAST_OUTCOME_TRUE,
                    1500, 0x85u);
    fc_fill_valid(&mix_f[6], 0x46u, 5000u, 1000, 2000);
    fc_fill_outcome(&mix_o[6], &mix_f[6], VCS_ZCODE_FORECAST_OUTCOME_TRUE,
                    2500, 0x86u);
    fc_fill_valid(&mix_f[7], 0x47u, 5000u, 1000, 2000);
    fc_fill_outcome(&mix_o[7], &mix_f[7],
                    VCS_ZCODE_FORECAST_OUTCOME_UNRESOLVED, 1500, 0x87u);

    struct vcs_zcode_forecast_calibration_v1 clean_cal, mix_cal, empty_cal;
    failures += fc_check("mixed-calibration-ok",
        vcs_zcode_forecast_calibrate(mix_f, mix_o, 4, &clean_cal) ==
            VCS_ZCODE_FORECAST_OK &&
        vcs_zcode_forecast_calibrate(mix_f, mix_o, 8, &mix_cal) ==
            VCS_ZCODE_FORECAST_OK);

    unsigned ok = 1u;
    ok &= (unsigned)(mix_cal.total_inputs == 8u);
    ok &= (unsigned)(mix_cal.scored_count == 4u);
    ok &= (unsigned)(mix_cal.rejected_post_hoc_count == 2u);
    ok &= (unsigned)(mix_cal.rejected_expired_count == 1u);
    ok &= (unsigned)(mix_cal.unresolved_count == 1u);
    ok &= (unsigned)(mix_cal.rejected_invalid_count == 0u);
    ok &= (unsigned)(mix_cal.mean_brier_e8 == UINT64_C(4000000));
    ok &= (unsigned)(mix_cal.mean_log_mnat == 223u);
    ok &= (unsigned)(mix_cal.ece_bp == 2000u);
    ok &= (unsigned)(mix_cal.mean_brier_e8 == clean_cal.mean_brier_e8);
    ok &= (unsigned)(mix_cal.mean_log_mnat == clean_cal.mean_log_mnat);
    ok &= (unsigned)(mix_cal.ece_bp == clean_cal.ece_bp);
    ok &= (unsigned)(mix_cal.buckets[2].count == 2u);
    ok &= (unsigned)(mix_cal.buckets[8].count == 2u);
    ok &= (unsigned)(mix_cal.buckets[9].count == 0u);
    failures += fc_check("post-hoc-cannot-contaminate-calibration", ok != 0u);

    bool empty_ok = vcs_zcode_forecast_calibrate(NULL, NULL, 0, &empty_cal) ==
            VCS_ZCODE_FORECAST_OK &&
        fc_advisory_flags_ok(empty_cal.advisory_only, empty_cal.may_execute,
                             empty_cal.may_accept, empty_cal.may_schedule) &&
        empty_cal.scored_count == 0u && empty_cal.ece_bp == 0u;
    failures += fc_check("empty-calibration-safe", empty_ok);
    return failures;
}

static int fc_test_invalid_struct_inputs(void)
{
    int failures = 0;
    struct vcs_zcode_forecast_v1 base, bad;
    fc_fill_valid(&base, 0x55, 6000u, 1000, 2000);

    bad = base; bad.prob_bp = 10001u;
    failures += fc_check("reject-prob-out-of-range",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_PROB_RANGE);

    bad = base; memset(bad.subject_root, 0, 32);
    failures += fc_check("reject-missing-subject-root",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_ROOT_ZERO);

    bad = base; memset(bad.resolved_basis_root, 0, 32);
    failures += fc_check("reject-missing-resolved-basis-root",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_ROOT_ZERO);

    bad = base; bad.schema_version = 2u;
    failures += fc_check("reject-bad-schema-version",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_VERSION_ERROR);

    bad = base; bad.advisory_only = false;
    failures += fc_check("reject-non-advisory",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_AUTHORITY);

    bad = base; bad.may_execute = true;
    failures += fc_check("reject-may-execute",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_AUTHORITY);

    bad = base; bad.may_accept = true;
    failures += fc_check("reject-may-accept",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_AUTHORITY);

    bad = base; bad.may_schedule = true;
    failures += fc_check("reject-may-schedule",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_AUTHORITY);

    bad = base; bad.subject_kind = 0u;
    failures += fc_check("reject-bad-subject-kind",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_SUBJECT_KIND);

    bad = base; bad.horizon_unix = bad.created_unix;
    failures += fc_check("reject-nonpositive-horizon",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_TIMESTAMP);

    bad = base; bad.predictor_id[0] = '\0';
    failures += fc_check("reject-empty-predictor",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_PREDICTOR);

    bad = base; bad.predictor_id[30] = 'x';
    failures += fc_check("reject-dirty-predictor-padding",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_PREDICTOR);

    bad = base; bad.rationale[0] = '\n';
    failures += fc_check("reject-control-char-rationale",
        vcs_zcode_forecast_validate(&bad) == VCS_ZCODE_FORECAST_RATIONALE);
    return failures;
}

static int fc_test_invalid_wire_and_binding(void)
{
    int failures = 0;
    struct vcs_zcode_forecast_v1 base, parsed;
    uint8_t wire[VCS_ZCODE_FORECAST_WIRE_BYTES];
    uint8_t bad_wire[VCS_ZCODE_FORECAST_WIRE_BYTES];
    uint8_t root[32];
    fc_fill_valid(&base, 0x55, 6000u, 1000, 2000);
    (void)vcs_zcode_forecast_serialize(&base, wire);

    memcpy(bad_wire, wire, sizeof(wire));
    bad_wire[0] ^= 0xffu;
    failures += fc_check("reject-wire-bad-magic",
        vcs_zcode_forecast_parse(bad_wire, sizeof(bad_wire), &parsed) ==
            VCS_ZCODE_FORECAST_MAGIC);

    memcpy(bad_wire, wire, sizeof(wire));
    bad_wire[13] |= VCS_ZCODE_FORECAST_AUTH_MAY_EXECUTE;
    failures += fc_check("reject-wire-tampered-authority-bit",
        vcs_zcode_forecast_parse(bad_wire, sizeof(bad_wire), &parsed) ==
            VCS_ZCODE_FORECAST_AUTHORITY);

    memcpy(bad_wire, wire, sizeof(wire));
    bad_wire[14] = 1u;
    failures += fc_check("reject-wire-nonzero-reserved",
        vcs_zcode_forecast_parse(bad_wire, sizeof(bad_wire), &parsed) ==
            VCS_ZCODE_FORECAST_RESERVED);

    failures += fc_check("reject-wire-truncated",
        vcs_zcode_forecast_parse(wire, sizeof(wire) - 1u, &parsed) ==
            VCS_ZCODE_FORECAST_WIRE_SIZE);

    struct vcs_zcode_forecast_outcome_v1 bad_out;
    struct vcs_zcode_forecast_score_v1 score;
    fc_fill_outcome(&bad_out, &base, VCS_ZCODE_FORECAST_OUTCOME_TRUE,
                    1500, 0x91u);
    bad_out.forecast_root[0] ^= 1u;
    failures += fc_check("reject-outcome-root-mismatch",
        vcs_zcode_forecast_score_pair(&base, &bad_out, &score) ==
            VCS_ZCODE_FORECAST_BINDING);

    fc_fill_outcome(&bad_out, &base, VCS_ZCODE_FORECAST_OUTCOME_TRUE,
                    1500, 0x91u);
    memset(bad_out.evidence_root, 0, 32);
    failures += fc_check("reject-outcome-zero-evidence",
        vcs_zcode_forecast_score_pair(&base, &bad_out, &score) ==
            VCS_ZCODE_FORECAST_ROOT_ZERO);

    failures += fc_check("reject-null-validate",
        vcs_zcode_forecast_validate(NULL) == VCS_ZCODE_FORECAST_NULL);
    failures += fc_check("reject-null-root",
        vcs_zcode_forecast_root(NULL, root) == VCS_ZCODE_FORECAST_NULL);
    failures += fc_check("reject-alias-root",
        vcs_zcode_forecast_root(&base, base.subject_root) ==
            VCS_ZCODE_FORECAST_ALIAS);
    failures += fc_check("error-string-post-hoc",
        strcmp(vcs_zcode_forecast_error_string(
                   VCS_ZCODE_FORECAST_POST_HOC), "post-hoc") == 0);
    return failures;
}

int test_zcode_forecast(void)
{
    int failures = 0;
    failures += fc_test_wire_roundtrip();
    failures += fc_test_cas_store_load();
    failures += fc_test_scoring_golden();
    failures += fc_test_scoring_sweep();
    failures += fc_test_temporal_and_perfect_calibration();
    failures += fc_test_post_hoc_exclusion_and_ece();
    failures += fc_test_invalid_struct_inputs();
    failures += fc_test_invalid_wire_and_binding();
    return failures;
}

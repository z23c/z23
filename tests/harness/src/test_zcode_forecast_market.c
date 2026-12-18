/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Unit & CLI tests for Slice 48 — passive advisory forecast market:
 * 5-domain question IDs, strict ex-ante ordering, 248-byte provenance CAS,
 * Kish n_eff_bp anti-echo-chamber ensemble, causal rolling H0 baselines,
 * zcode.focus.forecast / zcode.focus.calibrate, and optional story.show /
 * story.focus advisory_forecasts[] projection. */
#include "base/hex.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "config/native_command_handlers_gen.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/directory_compat.h"
#include "test/test_core.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_forecast.h"
#include "vcs/zcode_forecast_market.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fm_check(const char *name, bool ok)
{
    printf("  zcode_forecast_market: %s... %s\n", name, ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static bool fm_json_bool_eq(const struct json_value *obj, const char *key,
                            bool expected)
{
    const struct json_value *v = json_get(obj, key);
    return v && v->type == JSON_BOOL && json_get_bool(v) == expected;
}

static bool fm_advisory_json_ok(const struct json_value *obj, bool has_deploy)
{
    unsigned ok = 1u;
    ok &= (unsigned)fm_json_bool_eq(obj, "advisory_only", true);
    ok &= (unsigned)fm_json_bool_eq(obj, "may_execute", false);
    ok &= (unsigned)fm_json_bool_eq(obj, "may_accept", false);
    ok &= (unsigned)fm_json_bool_eq(obj, "may_schedule", false);
    if (has_deploy) ok &= (unsigned)fm_json_bool_eq(obj, "may_deploy", false);
    return ok != 0u;
}

static void fm_fill_forecast(struct vcs_zcode_forecast_v1 *f,
                             const uint8_t subj[32], const uint8_t basis[32],
                             uint16_t prob_bp, int64_t created, int64_t horizon,
                             const char *predictor)
{
    vcs_zcode_forecast_init(f);
    f->subject_kind = VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE;
    f->prob_bp = prob_bp;
    f->created_unix = created;
    f->horizon_unix = horizon;
    memcpy(f->subject_root, subj, 32);
    memcpy(f->resolved_basis_root, basis, 32);
    memcpy(f->predictor_id, predictor, strlen(predictor));
    (void)vcs_zcode_forecast_set_rationale(f, "passive shadow estimate");
}

static void fm_fill_prov(struct vcs_zcode_forecast_provenance_v1 *p,
                         const struct vcs_zcode_forecast_v1 *f,
                         uint8_t lin_tag, uint8_t ctx_tag, uint8_t host_tag,
                         const char *model, const uint8_t ev_root[32])
{
    vcs_zcode_forecast_provenance_init(p);
    (void)vcs_zcode_forecast_root(f, p->forecast_root);
    memset(p->parent_lineage_id, lin_tag, 32);
    memset(p->context_digest, ctx_tag, 32);
    memset(p->host_id, host_tag, 32);
    memcpy(p->model_family, model, strlen(model));
    if (ev_root) {
        uint8_t arr[1][32];
        memcpy(arr[0], ev_root, 32);
        uint16_t uniq = 0;
        (void)vcs_zcode_forecast_evidence_set_root(
            arr, 1, p->evidence_set_root, &uniq);
        p->evidence_root_count = uniq;
        p->observed_mask |= VCS_ZCODE_FORECAST_PROV_OBS_EVIDENCE;
    }
    p->observed_mask |= VCS_ZCODE_FORECAST_PROV_OBS_TOKENS |
        VCS_ZCODE_FORECAST_PROV_OBS_LATENCY;
    p->prompt_tokens = 400u;
    p->completion_tokens = 80u;
    p->forecast_latency_ms = 120u;
}

static int fm_test_domains_and_ex_ante(void)
{
    int failures = 0;
    static const char *const domains[5] = {
        "land.accept.v1",
        "proof.duration_ms",
        "proof.cpu_ms",
        "platform.pass.Darwin.arm64",
        "bench.delta_bp",
    };
    uint8_t qroots[5][32];
    bool all_ok = true;
    for (size_t i = 0; i < 5; i++) {
        enum vcs_zcode_forecast_domain k = VCS_ZCODE_FORECAST_DOMAIN_UNKNOWN;
        uint8_t sk = 0, op = 0;
        if (!vcs_zcode_forecast_domain_parse(domains[i], &k, &sk, &op) ||
            vcs_zcode_forecast_question_root(domains[i], op, 60000, NULL, NULL,
                                             qroots[i]) !=
                VCS_ZCODE_FORECAST_OK)
            all_ok = false;
    }
    for (size_t i = 0; i < 5; i++)
        for (size_t j = i + 1; j < 5; j++)
            if (memcmp(qroots[i], qroots[j], 32) == 0) all_ok = false;
    failures += fm_check("5-domains-parse-and-distinct-question-roots", all_ok);
    failures += fm_check("invalid-domain-rejected",
        !vcs_zcode_forecast_domain_parse("platform.pass.onlyone", NULL, NULL, NULL) &&
        !vcs_zcode_forecast_domain_parse("unknown.domain", NULL, NULL, NULL));

    uint8_t s1[32], s2[32], s3[32];
    const uint8_t payload[] = "tip1234:base5678";
    unsigned sok = 1u;
    sok &= (unsigned)(vcs_zcode_forecast_subject_root(
        VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE, payload,
        sizeof(payload) - 1u, s1) == VCS_ZCODE_FORECAST_OK);
    sok &= (unsigned)(vcs_zcode_forecast_subject_root(
        VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE, payload,
        sizeof(payload) - 1u, s2) == VCS_ZCODE_FORECAST_OK);
    sok &= (unsigned)(vcs_zcode_forecast_subject_root(
        VCS_ZCODE_FORECAST_SUBJECT_BUILD_GATE, payload,
        sizeof(payload) - 1u, s3) == VCS_ZCODE_FORECAST_OK);
    sok &= (unsigned)(memcmp(s1, s2, 32) == 0 && memcmp(s1, s3, 32) != 0);
    failures += fm_check("subject-root-deterministic-and-kind-separated",
                         sok != 0u);

    struct vcs_zcode_forecast_v1 f;
    fm_fill_forecast(&f, s1, qroots[0], 7000u, 1000, 2000, "agent:neon");
    failures += fm_check("ex-ante-valid-before-event-start",
        vcs_zcode_forecast_check_ex_ante(&f, 1200, 1500) ==
            VCS_ZCODE_FORECAST_OK);
    failures += fm_check("ex-ante-rejects-created-ge-event-start",
        vcs_zcode_forecast_check_ex_ante(&f, 1000, 1500) ==
            VCS_ZCODE_FORECAST_POST_HOC &&
        vcs_zcode_forecast_check_ex_ante(&f, 950, 1500) ==
            VCS_ZCODE_FORECAST_POST_HOC);
    failures += fm_check("ex-ante-rejects-created-ge-resolved-no-start",
        vcs_zcode_forecast_check_ex_ante(&f, 0, 1000) ==
            VCS_ZCODE_FORECAST_POST_HOC &&
        vcs_zcode_forecast_check_ex_ante(&f, 0, 999) ==
            VCS_ZCODE_FORECAST_POST_HOC);
    failures += fm_check("ex-ante-rejects-expired-and-inverted-start",
        vcs_zcode_forecast_check_ex_ante(&f, 1200, 2001) ==
            VCS_ZCODE_FORECAST_EXPIRED &&
        vcs_zcode_forecast_check_ex_ante(&f, 1600, 1500) ==
            VCS_ZCODE_FORECAST_TIMESTAMP);
    return failures;
}

static int fm_test_provenance_wire_and_cas(void)
{
    int failures = 0;
    uint8_t subj[32], basis[32], ev[32];
    memset(subj, 0x21, 32); memset(basis, 0x32, 32); memset(ev, 0x43, 32);
    struct vcs_zcode_forecast_v1 f;
    struct vcs_zcode_forecast_provenance_v1 p, dec, loaded;
    fm_fill_forecast(&f, subj, basis, 8200u, 1700000100, 1700003600, "agent:a");
    fm_fill_prov(&p, &f, 0xaa, 0xbb, 0xcc, "gpt-6.2-sol", ev);

    uint8_t wire[VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES];
    uint8_t root1[32], root2[32], stored[32];
    failures += fm_check("prov-serialize-248B-magic",
        vcs_zcode_forecast_provenance_serialize(&p, wire) ==
            VCS_ZCODE_FORECAST_OK &&
        memcmp(wire, "ZCFPRV1\n", 8) == 0);

    unsigned rt = 1u;
    rt &= (unsigned)(vcs_zcode_forecast_provenance_parse(
        wire, sizeof(wire), &dec) == VCS_ZCODE_FORECAST_OK);
    rt &= (unsigned)(vcs_zcode_forecast_provenance_root(&p, root1) ==
                     VCS_ZCODE_FORECAST_OK);
    rt &= (unsigned)(vcs_zcode_forecast_provenance_root(&dec, root2) ==
                     VCS_ZCODE_FORECAST_OK);
    rt &= (unsigned)(memcmp(root1, root2, 32) == 0);
    rt &= (unsigned)(strcmp(dec.model_family, "gpt-6.2-sol") == 0);
    rt &= (unsigned)(dec.prompt_tokens == 400u && dec.completion_tokens == 80u);
    rt &= (unsigned)(dec.forecast_latency_ms == 120u &&
                     dec.evidence_root_count == 1u);
    failures += fm_check("prov-parse-roundtrip-exact", rt != 0u);

    uint8_t bad_wire[VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES];
    memcpy(bad_wire, wire, sizeof(wire));
    bad_wire[240] = 0x01;
    bool res_rej = vcs_zcode_forecast_provenance_parse(
        bad_wire, sizeof(bad_wire), &dec) == VCS_ZCODE_FORECAST_RESERVED;
    bad_wire[0] = 'X';
    bool mag_rej = vcs_zcode_forecast_provenance_parse(
        bad_wire, sizeof(bad_wire), &dec) == VCS_ZCODE_FORECAST_MAGIC;
    failures += fm_check("prov-rejects-reserved-padding-and-bad-magic",
                         res_rej && mag_rej);

    char ws[512];
    test_make_tmpdir(ws, sizeof(ws), "zcode_forecast_mkt", "prov_cas");
    unsigned cas = 1u;
    cas &= (unsigned)(vcs_zcode_forecast_provenance_store(ws, &p, stored) ==
                      VCS_ZCODE_FORECAST_OK);
    cas &= (unsigned)(memcmp(stored, root1, 32) == 0);
    cas &= (unsigned)(vcs_zcode_forecast_provenance_load(ws, stored, &loaded) ==
                      VCS_ZCODE_FORECAST_OK);
    cas &= (unsigned)(memcmp(loaded.forecast_root, p.forecast_root, 32) == 0);
    failures += fm_check("prov-cas-store-and-load", cas != 0u);
    test_rm_rf(ws);
    return failures;
}

static bool fm_ens10_ok(const struct vcs_zcode_forecast_ensemble_v1 *e)
{
    unsigned ok = 1u;
    ok &= (unsigned)(e->advisory_only && !e->may_execute &&
                     !e->may_accept && !e->may_schedule);
    ok &= (unsigned)(e->raw_count == 10u && e->cluster_count == 1u);
    ok &= (unsigned)(e->unattested_count == 0u && e->n_eff_bp == 10000u);
    ok &= (unsigned)(e->weighted_prob_bp == 9000u &&
                     e->raw_mean_prob_bp == 9000u && e->echo_shift_bp == 0u);
    ok &= (unsigned)(e->distinct_evidence_roots == 1u &&
                     e->evidence_coverage_bp == 10000u);
    return ok != 0u;
}

static bool fm_ens11_ok(const struct vcs_zcode_forecast_ensemble_v1 *e)
{
    unsigned ok = 1u;
    ok &= (unsigned)(e->raw_count == 11u && e->cluster_count == 2u);
    ok &= (unsigned)(e->n_eff_bp == 20000u && e->weighted_prob_bp == 5000u);
    ok &= (unsigned)(e->raw_mean_prob_bp == 8273u && e->echo_shift_bp == 3273u);
    ok &= (unsigned)(e->iqr_bp == 0u && e->cluster_iqr_bp == 8000u);
    ok &= (unsigned)(e->stdev_bp == 4000u && e->distinct_evidence_roots == 2u);
    return ok != 0u;
}

static int fm_test_echo_chamber_kish_neff(void)
{
    int failures = 0;
    uint8_t subj[32], basis[32], ev1[32], ev2[32];
    memset(subj, 0x51, 32); memset(basis, 0x62, 32);
    memset(ev1, 0x73, 32); memset(ev2, 0x84, 32);

    struct vcs_zcode_forecast_ensemble_item_v1 items[11];
    memset(items, 0, sizeof(items));
    for (size_t i = 0; i < 10; i++) {
        char pid[32];
        snprintf(pid, sizeof(pid), "agent:astra-%zu", i);
        fm_fill_forecast(&items[i].forecast, subj, basis, 9000u,
                         1700000100 + (int64_t)i, 1700003600, pid);
        items[i].has_provenance = true;
        fm_fill_prov(&items[i].provenance, &items[i].forecast,
                     0xaa, 0xbb, 0xcc, "astra-clone-v1", ev1);
    }
    struct vcs_zcode_forecast_ensemble_v1 ens10;
    failures += fm_check("10-astra-clones-neff-is-10000",
        vcs_zcode_forecast_ensemble_compute(items, 10, &ens10) ==
            VCS_ZCODE_FORECAST_OK && fm_ens10_ok(&ens10));

    fm_fill_forecast(&items[10].forecast, subj, basis, 1000u,
                     1700000120, 1700003600, "reviewer:indep");
    items[10].has_provenance = true;
    fm_fill_prov(&items[10].provenance, &items[10].forecast,
                 0x11, 0x22, 0x33, "claude-opus-4", ev2);
    struct vcs_zcode_forecast_ensemble_v1 ens11;
    failures += fm_check("10-clones-plus-1-indep-neff-20000-and-50-50-weight",
        vcs_zcode_forecast_ensemble_compute(items, 11, &ens11) ==
            VCS_ZCODE_FORECAST_OK && fm_ens11_ok(&ens11));

    for (size_t i = 0; i < 10; i++)
        memset(items[i].provenance.host_id, (uint8_t)(0x10 + i), 32);
    struct vcs_zcode_forecast_ensemble_v1 ens_hosts;
    failures += fm_check("10-clones-distinct-hosts-neff-10471",
        vcs_zcode_forecast_ensemble_compute(items, 10, &ens_hosts) ==
            VCS_ZCODE_FORECAST_OK && ens_hosts.n_eff_bp == 10471u);

    for (size_t i = 0; i < 10; i++) items[i].has_provenance = false;
    struct vcs_zcode_forecast_ensemble_v1 ens_unatt;
    failures += fm_check("10-unattested-fail-closed-neff-10000",
        vcs_zcode_forecast_ensemble_compute(items, 10, &ens_unatt) ==
            VCS_ZCODE_FORECAST_OK && ens_unatt.unattested_count == 10u &&
        ens_unatt.cluster_count == 1u && ens_unatt.n_eff_bp == 10000u);
    return failures;
}

static bool fm_good_eval_ok(const struct vcs_zcode_forecast_baseline_eval_v1 *e)
{
    unsigned ok = 1u;
    ok &= (unsigned)(e->h0_available && e->bss_available && e->bss_bp > 5000);
    ok &= (unsigned)(e->lss_available && e->lss_mnat_delta > 0);
    ok &= (unsigned)(e->trimmed1_available && e->lss_mnat_delta_trimmed1 > 0);
    ok &= (unsigned)(e->bootstrap_ci_available &&
                     e->bootstrap_bss_ci95_lo_bp > 0);
    return ok != 0u;
}

static int fm_test_causal_baselines(void)
{
    int failures = 0;
    struct vcs_zcode_forecast_history_point_v1 hist[30];
    for (size_t i = 0; i < 30; i++) {
        hist[i].event_end_unix = 1000 + (int64_t)i * 10;
        hist[i].outcome_true = (i % 5u) != 0u;
        hist[i].valid = true;
    }

    struct vcs_zcode_forecast_baseline_h0_v1 h0;
    vcs_zcode_forecast_baseline_h0_compute(hist, 19, false, 0, 5000, 50, 20, &h0);
    failures += fm_check("baseline-insufficient-samples-not-fabricated",
                         !h0.available);

    vcs_zcode_forecast_baseline_h0_compute(hist, 30, true, 0, 5000, 50, 20, &h0);
    bool cap_ref = !h0.available;
    vcs_zcode_forecast_baseline_h0_compute(hist, 30, false, 1, 5000, 50, 20, &h0);
    failures += fm_check("baseline-capped-or-omitted-not-fabricated",
                         cap_ref && !h0.available);

    vcs_zcode_forecast_baseline_h0_compute(hist, 30, false, 0, 1100, 50, 20, &h0);
    failures += fm_check("baseline-strict-causal-cutoff-excludes-future",
                         !h0.available);

    vcs_zcode_forecast_baseline_h0_compute(hist, 25, false, 0, 5000, 50, 20, &h0);
    bool h0_ok = h0.available && h0.sample_count == 25u &&
        h0.hits == 20u && h0.prob_bp == 8000u;
    failures += fm_check("baseline-valid-h0-8000bp", h0_ok);

    struct vcs_zcode_forecast_skill_item_v1 good[20], bad[20];
    for (size_t i = 0; i < 20; i++) {
        bool hit = (i % 5u) != 0u;
        good[i] = (struct vcs_zcode_forecast_skill_item_v1){
            .model_prob_bp = hit ? 9500u : 2000u, .h0_prob_bp = 8000u,
            .h0_available = true, .outcome_true = hit,
        };
        bad[i] = (struct vcs_zcode_forecast_skill_item_v1){
            .model_prob_bp = (i == 0) ? 9900u : (hit ? 8200u : 7800u),
            .h0_prob_bp = 8000u, .h0_available = true, .outcome_true = hit,
        };
    }
    struct vcs_zcode_forecast_baseline_eval_v1 ev_good, ev_bad;
    bool g_ok = vcs_zcode_forecast_baseline_evaluate(
        good, 20, 50, 20, 200, &ev_good) == VCS_ZCODE_FORECAST_OK &&
        fm_good_eval_ok(&ev_good);
    bool b_ok = vcs_zcode_forecast_baseline_evaluate(
        bad, 20, 50, 20, 200, &ev_bad) == VCS_ZCODE_FORECAST_OK &&
        ev_bad.bss_available && ev_bad.bss_bp < 0 &&
        ev_bad.lss_mnat_delta < 0 &&
        ev_bad.lss_mnat_delta_trimmed1 > ev_bad.lss_mnat_delta;
    failures += fm_check("baseline-positive-bss-and-lss-trimmed1", g_ok);
    failures += fm_check("baseline-negative-bss-and-outlier-trimmed1-check",
                         b_ok);
    return failures;
}

static bool fm_exec_cmd(const struct zcl_command_registry *reg,
                        const char *path, const struct json_value *input,
                        struct zcl_command_reply *reply)
{
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(reg, path, NULL);
    if (!spec || !spec->handler) return false;
    char why[256] = {0};
    if (!zcl_command_registry_input_validate(spec, input, why, sizeof(why))) {
        printf("  input_validate failed for %s: %s\n", path, why);
        return false;
    }
    struct zcl_command_request req = { .input = input };
    spec->handler(&req, reply);
    return true;
}

static bool fm_build_forecast_input(struct json_value *in, const char *ws,
                                    const char *subj_hex, uint16_t prob_bp,
                                    int64_t created, const char *pred,
                                    const char *lin, const char *ctx_d,
                                    const char *host, const char *model,
                                    const char *ev_hex)
{
    struct json_value evs, ev0;
    json_init(&evs); json_set_array(&evs);
    json_init(&ev0); json_set_str(&ev0, ev_hex);
    unsigned ok = 1u;
    ok &= (unsigned)json_push_back(&evs, &ev0);
    ok &= (unsigned)json_push_kv_str(in, "workspace", ws);
    ok &= (unsigned)json_push_kv_str(in, "domain", "land.accept.v1");
    ok &= (unsigned)json_push_kv_str(in, "subject_root", subj_hex);
    ok &= (unsigned)json_push_kv_int(in, "prob_bp", prob_bp);
    ok &= (unsigned)json_push_kv_int(in, "created_unix", created);
    ok &= (unsigned)json_push_kv_int(in, "horizon_unix", created + 3600);
    ok &= (unsigned)json_push_kv_str(in, "predictor_id", pred);
    ok &= (unsigned)json_push_kv_str(in, "rationale", "cli shadow forecast");
    ok &= (unsigned)json_push_kv_str(in, "parent_lineage_id", lin);
    ok &= (unsigned)json_push_kv_str(in, "context_digest", ctx_d);
    ok &= (unsigned)json_push_kv_str(in, "host_id", host);
    ok &= (unsigned)json_push_kv_str(in, "model_family", model);
    ok &= (unsigned)json_push_kv(in, "evidence_roots", &evs);
    ok &= (unsigned)json_push_kv_int(in, "prompt_tokens", 300);
    ok &= (unsigned)json_push_kv_int(in, "completion_tokens", 50);
    ok &= (unsigned)json_push_kv_int(in, "forecast_latency_ms", 110);
    json_free(&ev0);
    json_free(&evs);
    return ok != 0u;
}

static bool fm_submit_forecast_cli(const struct zcl_command_registry *reg,
                                   const char *ws, const char *subj_hex,
                                   uint16_t prob_bp, int64_t created,
                                   const char *pred, const char *lin,
                                   const char *ctx_d, const char *host,
                                   const char *model, const char *ev_hex,
                                   char froot_out[65], char basis_out[65])
{
    struct json_value in;
    json_init(&in); json_set_object(&in);
    bool ok = fm_build_forecast_input(&in, ws, subj_hex, prob_bp, created,
                                      pred, lin, ctx_d, host, model, ev_hex);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.zcode_focus_forecast.v1");
    if (ok) ok = fm_exec_cmd(reg, "zcode.focus.forecast", &in, &reply);
    ok = ok && reply.status == ZCL_COMMAND_STATUS_PASSED &&
        fm_advisory_json_ok(&reply.data, true);
    if (ok && froot_out) {
        const char *fr = json_get_str(json_get(&reply.data, "forecast_root"));
        ok = fr && strlen(fr) == 64u;
        if (ok) memcpy(froot_out, fr, 65);
    }
    if (ok && basis_out) {
        const char *br = json_get_str(
            json_get(&reply.data, "resolved_basis_root"));
        ok = br && strlen(br) == 64u;
        if (ok) memcpy(basis_out, br, 65);
    }
    zcl_command_reply_free(&reply);
    json_free(&in);
    return ok;
}

static bool fm_write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    size_t len = strlen(text);
    bool ok = fwrite(text, 1, len, f) == len;
    fclose(f);
    return ok;
}

static bool fm_setup_zcode_workspace(const char *ws)
{
    char path[600];
    static const char *const dirs[3] = { "src", "include", "tests" };
    for (size_t i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s/%s", ws, dirs[i]);
        if (platform_directory_create(path, 0700) != 0) return false;
    }
    snprintf(path, sizeof(path), "%s/LICENSE", ws);
    if (!fm_write_file(path, "MIT\n")) return false;
    snprintf(path, sizeof(path), "%s/include/x.h", ws);
    if (!fm_write_file(path, "int x(void);\n")) return false;
    snprintf(path, sizeof(path), "%s/src/x.c", ws);
    if (!fm_write_file(path, "int x(void) { return 42; }\n")) return false;
    snprintf(path, sizeof(path), "%s/tests/test.c", ws);
    if (!fm_write_file(path, "int main(void) { return 0; }\n")) return false;
    snprintf(path, sizeof(path), "%s/zcode-package.json", ws);
    return fm_write_file(
        path,
        "{\"schema\":1,\"name\":\"fixture/forecast-mkt\",\"semver\":\"0.1.0\","
        "\"language\":\"c23\",\"license\":\"MIT\",\"include_dir\":\"include\","
        "\"source_dir\":\"src\",\"dependencies\":[]}\n");
}

static bool fm_start_work_item(const struct zcl_command_registry *reg,
                               const char *ws, char work_id[64],
                               char task_hex[65])
{
    struct json_value ws_in;
    json_init(&ws_in); json_set_object(&ws_in);
    (void)json_push_kv_str(&ws_in, "workspace", ws);
    (void)json_push_kv_str(&ws_in, "goal", "Verify advisory forecast story view");
    (void)json_push_kv_str(&ws_in, "profile", "quick");
    (void)json_push_kv_bool(&ws_in, "details", true);
    struct zcl_command_reply ws_rep;
    zcl_command_reply_init(&ws_rep, "zcl.zcode_work_start.v1");
    bool ok = fm_exec_cmd(reg, "zcode.work.start", &ws_in, &ws_rep) &&
        ws_rep.status == ZCL_COMMAND_STATUS_PASSED;
    if (ok) {
        const char *wid = json_get_str(json_get(&ws_rep.data, "work_id"));
        const struct json_value *exp = json_get(&ws_rep.data, "expert");
        const char *tr = exp ? json_get_str(json_get(exp, "task_root")) : NULL;
        ok = wid && wid[0] && tr && strlen(tr) == 64u;
        if (ok) {
            snprintf(work_id, 64, "%s", wid);
            memcpy(task_hex, tr, 65);
        }
    }
    zcl_command_reply_free(&ws_rep);
    json_free(&ws_in);
    return ok;
}

static bool fm_write_outcomes_fixture(const char *feed_path,
                                      const char froots[11][65],
                                      const char *task_hex,
                                      const char *basis_hex,
                                      const char *ev_a, const char *ev_b)
{
    FILE *ff = fopen(feed_path, "wb");
    if (!ff) return false;
    for (int i = 0; i < 25; i++) {
        fprintf(ff, "{\"kind\":\"history\",\"event_end_unix\":%d,"
                "\"outcome\":%s}\n",
                1699990000 + i * 10, (i % 5 != 0) ? "true" : "false");
    }
    for (int i = 0; i < 10; i++) {
        fprintf(ff, "{\"forecast_root\":\"%s\",\"subject_root\":\"%s\","
                "\"resolved_basis_root\":\"%s\",\"evidence_root\":\"%s\","
                "\"outcome\":true,\"event_start_unix\":1700000200,"
                "\"resolved_unix\":1700000500}\n",
                froots[i], task_hex, basis_hex, ev_a);
    }
    fprintf(ff, "{\"forecast_root\":\"%s\",\"subject_root\":\"%s\","
            "\"resolved_basis_root\":\"%s\",\"evidence_root\":\"%s\","
            "\"outcome\":false,\"event_start_unix\":1700000110,"
            "\"resolved_unix\":1700000500}\n",
            froots[10], task_hex, basis_hex, ev_b);
    fclose(ff);
    return true;
}

static bool fm_check_calibrate_cli(const struct zcl_command_registry *reg,
                                   const char *ws, const char *feed_path,
                                   int *failures)
{
    struct json_value cal_in;
    json_init(&cal_in); json_set_object(&cal_in);
    (void)json_push_kv_str(&cal_in, "workspace", ws);
    (void)json_push_kv_str(&cal_in, "domain", "land.accept.v1");

    struct zcl_command_reply r0;
    zcl_command_reply_init(&r0, "zcl.zcode_focus_calibrate.v1");
    unsigned ok0 = (unsigned)(fm_exec_cmd(reg, "zcode.focus.calibrate", &cal_in,
                                          &r0) &&
                              r0.status == ZCL_COMMAND_STATUS_PASSED);
    ok0 &= (unsigned)fm_advisory_json_ok(&r0.data, false);
    ok0 &= (unsigned)fm_json_bool_eq(&r0.data, "stored", false);
    const struct json_value *corr = json_get(&r0.data, "correlation");
    const struct json_value *base = json_get(&r0.data, "baselines");
    const struct json_value *over = json_get(&r0.data, "overhead");
    if (corr && base && over) {
        ok0 &= (unsigned)(json_get_int(json_get(corr, "n_eff_bp")) == 20000);
        ok0 &= (unsigned)(json_get_int(json_get(corr, "weighted_prob_bp")) == 5000);
        ok0 &= (unsigned)(json_get_int(json_get(corr, "raw_count")) == 11);
        ok0 &= (unsigned)(json_get_int(json_get(corr, "cluster_count")) == 2);
        ok0 &= (unsigned)fm_json_bool_eq(base, "h0_available", false);
        ok0 &= (unsigned)(json_get(base, "bss_bp")->type == JSON_NULL);
        ok0 &= (unsigned)(json_get_int(json_get(over, "cas_bytes")) ==
                          11 * (424 + 248));
    } else {
        ok0 = 0u;
    }
    *failures += fm_check("cli-calibrate-no-outcomes-neff-20000-and-null-bss",
                          ok0 != 0u);
    zcl_command_reply_free(&r0);

    (void)json_push_kv_str(&cal_in, "outcomes", feed_path);
    struct zcl_command_reply r1;
    zcl_command_reply_init(&r1, "zcl.zcode_focus_calibrate.v1");
    unsigned ok1 = (unsigned)(fm_exec_cmd(reg, "zcode.focus.calibrate", &cal_in,
                                          &r1) &&
                              r1.status == ZCL_COMMAND_STATUS_PASSED);
    const struct json_value *cal = json_get(&r1.data, "calibration");
    const struct json_value *b1 = json_get(&r1.data, "baselines");
    if (cal && b1) {
        ok1 &= (unsigned)(json_get_int(json_get(cal, "scored_count")) == 10);
        ok1 &= (unsigned)(json_get_int(
            json_get(cal, "rejected_post_hoc_count")) == 1);
        ok1 &= (unsigned)fm_json_bool_eq(b1, "h0_available", true);
        ok1 &= (unsigned)(json_get_int(json_get(b1, "h0_prob_bp")) == 8000);
        ok1 &= (unsigned)(json_get_int(json_get(b1, "bss_bp")) > 0);
        ok1 &= (unsigned)(json_get_int(json_get(b1, "lss_mnat_delta")) > 0);
        ok1 &= (unsigned)(json_get(b1, "lss_mnat_delta_trimmed1")->type ==
                          JSON_INT);
    } else {
        ok1 = 0u;
    }
    *failures += fm_check(
        "cli-calibrate-with-outcomes-rejects-post-hoc-and-computes-bss",
        ok1 != 0u);
    zcl_command_reply_free(&r1);
    json_free(&cal_in);
    return ok0 && ok1;
}

static bool fm_json_equal(const struct json_value *a,
                          const struct json_value *b)
{
    size_t na = json_write(a, NULL, 0), nb = json_write(b, NULL, 0);
    if (na != nb) return false;
    char *ba = calloc(1, na + 1u), *bb = calloc(1, nb + 1u);
    bool eq = false;
    if (ba && bb) {
        json_write(a, ba, na + 1u);
        json_write(b, bb, nb + 1u);
        eq = memcmp(ba, bb, na) == 0;
    }
    free(ba);
    free(bb);
    return eq;
}

static int fm_check_story_cmd(const struct zcl_command_registry *reg,
                              const char *cmd, const char *ws,
                              const char *work_id)
{
    struct json_value in_def, in_false, in_true;
    json_init(&in_def); json_set_object(&in_def);
    json_init(&in_false); json_set_object(&in_false);
    json_init(&in_true); json_set_object(&in_true);
    (void)json_push_kv_str(&in_def, "workspace", ws);
    (void)json_push_kv_str(&in_def, "work", work_id);
    (void)json_push_kv_str(&in_false, "workspace", ws);
    (void)json_push_kv_str(&in_false, "work", work_id);
    (void)json_push_kv_bool(&in_false, "include_forecasts", false);
    (void)json_push_kv_str(&in_true, "workspace", ws);
    (void)json_push_kv_str(&in_true, "work", work_id);
    (void)json_push_kv_bool(&in_true, "include_forecasts", true);

    struct zcl_command_reply r_def, r_false, r_true;
    zcl_command_reply_init(&r_def, "zcl.story_test.v1");
    zcl_command_reply_init(&r_false, "zcl.story_test.v1");
    zcl_command_reply_init(&r_true, "zcl.story_test.v1");
    unsigned ok = 1u;
    ok &= (unsigned)(fm_exec_cmd(reg, cmd, &in_def, &r_def) &&
                     r_def.status == ZCL_COMMAND_STATUS_PASSED);
    ok &= (unsigned)(fm_exec_cmd(reg, cmd, &in_false, &r_false) &&
                     r_false.status == ZCL_COMMAND_STATUS_PASSED);
    ok &= (unsigned)(fm_exec_cmd(reg, cmd, &in_true, &r_true) &&
                     r_true.status == ZCL_COMMAND_STATUS_PASSED);
    ok &= (unsigned)fm_json_equal(&r_def.data, &r_false.data);
    ok &= (unsigned)(json_get(&r_def.data, "advisory_forecasts") == NULL);

    const struct json_value *af = json_get(&r_true.data, "advisory_forecasts");
    const struct json_value *row0 = af && af->type == JSON_ARR &&
        json_size(af) == 1u ? json_at(af, 0) : NULL;
    if (ok && row0) {
        ok &= (unsigned)(strcmp(json_get_str(json_get(&r_def.data, "status")),
                                json_get_str(json_get(&r_true.data, "status"))) == 0);
        ok &= (unsigned)(json_get_bool(json_get(&r_def.data, "complete")) ==
                         json_get_bool(json_get(&r_true.data, "complete")));
        ok &= (unsigned)(json_get_int(json_get(row0, "n_eff_bp")) == 20000);
        ok &= (unsigned)(json_get_int(json_get(row0, "weighted_prob_bp")) == 5000);
        ok &= (unsigned)fm_advisory_json_ok(row0, false);
    } else {
        ok = 0u;
    }

    char label[64];
    snprintf(label, sizeof(label), "%s-byte-identical-default-and-opt-in", cmd);
    int fail = fm_check(label, ok != 0u);
    zcl_command_reply_free(&r_def);
    zcl_command_reply_free(&r_false);
    zcl_command_reply_free(&r_true);
    json_free(&in_def); json_free(&in_false); json_free(&in_true);
    return fail;
}

static void fm_hex_fill(uint8_t byte, char out[65])
{
    uint8_t tmp[32];
    memset(tmp, byte, 32);
    zcl_hex_encode(tmp, 32, out);
}

static int fm_test_review_hardening_cli(const char *ws, const char *task_hex,
                                        const char *froot, const char *basis_hex,
                                        const char *ev_hex)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char bad_feed[600];
    snprintf(bad_feed, sizeof(bad_feed), "%s/bad_outcomes.jsonl", ws);
    FILE *ff = fopen(bad_feed, "wb");
    if (ff) {
        for (int i = 0; i < 25; i++)
            fprintf(ff, "{\"kind\":\"history\",\"event_end_unix\":%d,\"outcome\":true}\n",
                    1699990000 + i * 10);
        fprintf(ff, "{not valid json line\n");
        /* Inverted event_start_unix (1700000900) > resolved_unix (1700000500) */
        fprintf(ff, "{\"forecast_root\":\"%s\",\"subject_root\":\"%s\","
                "\"resolved_basis_root\":\"%s\",\"evidence_root\":\"%s\","
                "\"outcome\":true,\"event_start_unix\":1700000900,"
                "\"resolved_unix\":1700000500}\n",
                froot, task_hex, basis_hex, ev_hex);
        fclose(ff);
    }

    struct json_value cal_in;
    json_init(&cal_in); json_set_object(&cal_in);
    (void)json_push_kv_str(&cal_in, "workspace", ws);
    (void)json_push_kv_str(&cal_in, "domain", "land.accept.v1");
    (void)json_push_kv_str(&cal_in, "outcomes", bad_feed);
    struct zcl_command_reply rep;
    zcl_command_reply_init(&rep, "zcl.zcode_focus_calibrate.v1");
    unsigned ok = (unsigned)(fm_exec_cmd(reg, "zcode.focus.calibrate", &cal_in,
                                         &rep) &&
                             rep.status == ZCL_COMMAND_STATUS_PASSED);
    const struct json_value *cal = json_get(&rep.data, "calibration");
    const struct json_value *base = json_get(&rep.data, "baselines");
    if (cal && base) {
        ok &= (unsigned)(json_get_int(json_get(cal, "scored_count")) == 0);
        ok &= (unsigned)(json_get_int(json_get(cal, "rejected_invalid_count")) == 1);
        ok &= (unsigned)fm_json_bool_eq(base, "h0_available", false);
    } else {
        ok = 0u;
    }
    failures += fm_check("cli-inverted-event-start-and-corrupt-jsonl-fail-closed",
                         ok != 0u);
    zcl_command_reply_free(&rep);
    json_free(&cal_in);

    /* Present-but-out-of-range optional scalar fails closed in handler */
    struct json_value bad_in;
    json_init(&bad_in); json_set_object(&bad_in);
    (void)json_push_kv_str(&bad_in, "workspace", ws);
    (void)json_push_kv_str(&bad_in, "domain", "land.accept.v1");
    (void)json_push_kv_str(&bad_in, "subject_root", task_hex);
    (void)json_push_kv_int(&bad_in, "prob_bp", 5000);
    (void)json_push_kv_int(&bad_in, "created_unix", 1700000100);
    (void)json_push_kv_int(&bad_in, "horizon_unix", 1700003600);
    (void)json_push_kv_str(&bad_in, "predictor_id", "agent:bad");
    (void)json_push_kv_int(&bad_in, "subject_kind", 99);
    struct zcl_command_request req = { .input = &bad_in };
    struct zcl_command_reply bad_rep;
    zcl_command_reply_init(&bad_rep, "zcl.zcode_focus_forecast.v1");
    zcl_native_handle_zcode_focus_forecast(&req, &bad_rep);
    failures += fm_check("cli-forecast-bad-optional-subject-kind-rejected",
                         bad_rep.status == ZCL_COMMAND_STATUS_FAILED);
    zcl_command_reply_free(&bad_rep);
    json_free(&bad_in);
    return failures;
}

static int fm_test_review_hardening_unit(void)
{
    int failures = 0;
    struct vcs_zcode_forecast_history_point_v1 hist[30];
    for (size_t i = 0; i < 30; i++) {
        hist[i] = (struct vcs_zcode_forecast_history_point_v1){
            .event_end_unix = 1000 + (int64_t)i * 10,
            .outcome_true = true,
            .valid = true,
        };
    }
    struct vcs_zcode_forecast_baseline_h0_v1 h0;
    vcs_zcode_forecast_baseline_h0_compute(hist, 30, false, 0, 5000, 5, 20, &h0);
    failures += fm_check("baseline-window-below-min-samples-refused",
                         !h0.available);

    uint8_t ev[1][32], out[32];
    uint16_t uniq = 0;
    memset(ev[0], 0x55, 32);
    bool null_rej = vcs_zcode_forecast_evidence_set_root(
        NULL, 1, out, &uniq) == VCS_ZCODE_FORECAST_NULL;
    bool alias_rej = vcs_zcode_forecast_evidence_set_root(
        ev, 1, ev[0], &uniq) == VCS_ZCODE_FORECAST_ALIAS;
    failures += fm_check("evidence-set-root-null-and-alias-rejected",
                         null_rej && alias_rej);

    char ws[512], feed_path[600];
    test_make_tmpdir(ws, sizeof(ws), "zcode_forecast_mkt", "jsonl_corrupt");
    snprintf(feed_path, sizeof(feed_path), "%s/corrupt.jsonl", ws);
    (void)fm_write_file(
        feed_path,
        "{\"kind\":\"history\",\"event_end_unix\":1000,\"outcome\":true}\n"
        "not-json\n"
        "[1,2,3]\n");
    struct vcs_zcode_forecast_outcome_feed_v1 feed;
    bool loaded = vcs_zcode_forecast_outcome_feed_load_jsonl(
        feed_path, NULL, 0, &feed);
    failures += fm_check("jsonl-corrupt-and-nonobj-increment-omitted-rows",
                         loaded && feed.history_count == 1u &&
                         feed.history_omitted_rows == 2u);
    vcs_zcode_forecast_outcome_feed_free(&feed);
    test_rm_rf(ws);
    return failures;
}

static int fm_test_cli_end_to_end(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char ws[512], feed_path[600], work_id[64] = {0}, task_hex[65] = {0};
    test_make_tmpdir(ws, sizeof(ws), "zcode_forecast_cli", "e2e");
    snprintf(feed_path, sizeof(feed_path), "%s/outcomes.jsonl", ws);
    failures += fm_check("setup-sample-workspace", fm_setup_zcode_workspace(ws));
    bool work_ok = fm_start_work_item(reg, ws, work_id, task_hex);
    failures += fm_check("work-start-created-canonical-task", work_ok);
    if (!work_ok) {
        test_rm_rf(ws);
        return failures;
    }

    char lin_a[65], ctx_a[65], host_a[65], ev_a[65];
    char lin_b[65], ctx_b[65], host_b[65], ev_b[65];
    fm_hex_fill(0xaa, lin_a); fm_hex_fill(0xbb, ctx_a);
    fm_hex_fill(0xcc, host_a); fm_hex_fill(0xdd, ev_a);
    fm_hex_fill(0x11, lin_b); fm_hex_fill(0x22, ctx_b);
    fm_hex_fill(0x33, host_b); fm_hex_fill(0x44, ev_b);

    char froots[11][65], basis_hex[65] = {0};
    bool sealed = true;
    for (size_t i = 0; i < 10; i++) {
        char pid[32];
        snprintf(pid, sizeof(pid), "astra-%zu", i);
        sealed = sealed && fm_submit_forecast_cli(
            reg, ws, task_hex, 9000u, 1700000100 + (int64_t)i, pid,
            lin_a, ctx_a, host_a, "astra-v1", ev_a, froots[i], basis_hex);
    }
    sealed = sealed && fm_submit_forecast_cli(
        reg, ws, task_hex, 1000u, 1700000120, "indep-reviewer",
        lin_b, ctx_b, host_b, "claude-opus-4", ev_b, froots[10], basis_hex);
    failures += fm_check("cli-zcode-focus-forecast-sealed-11-with-advisory-flags",
                         sealed);
    (void)fm_write_outcomes_fixture(feed_path, froots, task_hex, basis_hex,
                                    ev_a, ev_b);
    (void)fm_check_calibrate_cli(reg, ws, feed_path, &failures);
    failures += fm_test_review_hardening_cli(ws, task_hex, froots[0],
                                             basis_hex, ev_a);
    failures += fm_check_story_cmd(reg, "story.show", ws, work_id);
    failures += fm_check_story_cmd(reg, "story.focus", ws, work_id);
    test_rm_rf(ws);
    return failures;
}

struct fm_pilot_fixture {
    uint8_t prereg[32];
    struct vcs_zcode_forecast_history_point_v1 hist[20];
    struct vcs_zcode_forecast_ensemble_item_v1 ret_fc[20];
    struct vcs_zcode_forecast_ensemble_item_v1 single_fc[20];
    struct vcs_zcode_forecast_ensemble_item_v1 multi_fc[20][2];
    struct vcs_zcode_forecast_pilot_question_v1 q[20];
    struct vcs_zcode_forecast_pilot_input_v1 input;
};

static void fm_pilot_fill_item(
    struct vcs_zcode_forecast_ensemble_item_v1 *it,
    const struct vcs_zcode_forecast_pilot_question_v1 *q,
    uint16_t prob_bp, int64_t created_unix, int64_t horizon_unix,
    const char *predictor, uint8_t lin_tag, uint8_t ctx_tag,
    uint8_t host_tag, const char *model_family)
{
    memset(it, 0, sizeof(*it));
    vcs_zcode_forecast_init(&it->forecast);
    it->forecast.subject_kind = VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE;
    it->forecast.forecast_kind = VCS_ZCODE_FORECAST_BINARY_OUTCOME;
    it->forecast.prob_bp = prob_bp;
    it->forecast.created_unix = created_unix;
    it->forecast.horizon_unix = horizon_unix;
    memcpy(it->forecast.subject_root, q->subject_root, 32);
    memcpy(it->forecast.resolved_basis_root, q->resolved_basis_root, 32);
    memcpy(it->forecast.focus_root, q->focus_root, 32);
    memcpy(it->forecast.story_graph_root, q->story_graph_root, 32);
    memcpy(it->forecast.attention_bid_root, q->attention_bid_root, 32);
    snprintf(it->forecast.predictor_id, sizeof(it->forecast.predictor_id),
             "%s", predictor);
    (void)vcs_zcode_forecast_set_rationale(&it->forecast, "pilot-arm");
    it->has_provenance = true;
    vcs_zcode_forecast_provenance_init(&it->provenance);
    (void)vcs_zcode_forecast_root(&it->forecast, it->provenance.forecast_root);
    memset(it->provenance.parent_lineage_id, lin_tag, 32);
    memset(it->provenance.context_digest, ctx_tag, 32);
    memset(it->provenance.host_id, host_tag, 32);
    snprintf(it->provenance.model_family, sizeof(it->provenance.model_family),
             "%s", model_family);
}

static void fm_pilot_build_golden(struct fm_pilot_fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    memset(fx->prereg, 0x71, 32);
    for (size_t h = 0; h < 20u; h++) {
        fx->hist[h] = (struct vcs_zcode_forecast_history_point_v1){
            .event_end_unix = 1000 + (int64_t)h * 10,
            .outcome_true = (h % 2u) == 0u,
            .valid = true,
        };
    }
    for (size_t i = 0; i < 20u; i++) {
        struct vcs_zcode_forecast_pilot_question_v1 *q = &fx->q[i];
        bool truth = (i % 2u) == 0u;
        uint16_t p = truth ? 10000u : 0u;
        memcpy(q->preregistration_root, fx->prereg, 32);
        memset(q->subject_root, (uint8_t)(0x10u + i), 32);
        memset(q->resolved_basis_root, (uint8_t)(0x40u + i), 32);
        memset(q->focus_root, (uint8_t)(0x60u + i), 32);
        memset(q->story_graph_root, (uint8_t)(0x80u + i), 32);
        memset(q->attention_bid_root, (uint8_t)(0xa0u + i), 32);
        memset(q->receipt_root, (uint8_t)(0xc0u + i), 32);
        q->event_start_unix = 5000 + (int64_t)i * 100;
        q->h0_cutoff_unix = 4000;
        memcpy(q->outcome.subject_root, q->subject_root, 32);
        memcpy(q->outcome.resolved_basis_root, q->resolved_basis_root, 32);
        memcpy(q->outcome.evidence_root, q->receipt_root, 32);
        q->outcome.resolved_unix = q->event_start_unix + 20;
        q->outcome.outcome = truth ? VCS_ZCODE_FORECAST_OUTCOME_TRUE
                                   : VCS_ZCODE_FORECAST_OUTCOME_FALSE;
        q->history = fx->hist;
        q->history_count = 20u;

        int64_t fc_t = q->event_start_unix - 10;
        int64_t hor_t = q->outcome.resolved_unix + 100;
        fm_pilot_fill_item(&fx->ret_fc[i], q, p, fc_t, hor_t,
                           "ret-arm", 0x11, 0x21, 0x31, "retrieval-v1");
        fm_pilot_fill_item(&fx->single_fc[i], q, p, fc_t, hor_t,
                           "single-arm", 0x12, 0x22, 0x32, "single-v1");
        fm_pilot_fill_item(&fx->multi_fc[i][0], q, p, fc_t, hor_t,
                           "multi-a", 0x13, 0x23, 0x33, "model-alpha");
        fm_pilot_fill_item(&fx->multi_fc[i][1], q, p, fc_t, hor_t,
                           "multi-b", 0x14, 0x24, 0x34, "model-beta");

        q->arms[VCS_ZCODE_FORECAST_PILOT_ARM_DETERMINISTIC] =
            (struct vcs_zcode_forecast_pilot_arm_input_v1){
                .present = true,
                .usage = {.has_cost = true, .cost_micro_usd = 0,
                          .has_invocations = true, .invocation_count = 0},
            };
        bool reused = (i == 0u || i == 1u);
        q->arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL] =
            (struct vcs_zcode_forecast_pilot_arm_input_v1){
                .present = true,
                .lesson_relevant = true,
                .verified_reuse = reused,
                .evidence_receipt_unix = fc_t - 50,
                .forecasts = &fx->ret_fc[i],
                .forecast_count = 1u,
                .usage = {
                    .has_cost = true,
                    .cost_micro_usd = reused ? 0u : 1000u,
                    .has_invocations = true,
                    .invocation_count = reused ? 0u : 1u,
                    .has_recomputation = true,
                    .proof_reuse_count = (i == 0u) ? 2u : ((i == 1u) ? 1u : 0u),
                    .duplicate_actions = reused ? 1u : 0u,
                },
            };
        q->arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL] =
            (struct vcs_zcode_forecast_pilot_arm_input_v1){
                .present = true,
                .forecasts = &fx->single_fc[i],
                .forecast_count = 1u,
                .usage = {.has_cost = true, .cost_micro_usd = 2000u,
                          .has_invocations = true, .invocation_count = 1u},
            };
        q->arms[VCS_ZCODE_FORECAST_PILOT_ARM_MULTI_MODEL] =
            (struct vcs_zcode_forecast_pilot_arm_input_v1){
                .present = true,
                .forecasts = fx->multi_fc[i],
                .forecast_count = 2u,
                .usage = {.has_cost = true, .cost_micro_usd = 3000u,
                          .has_invocations = true, .invocation_count = 2u},
            };
    }
    memcpy(fx->input.preregistration_root, fx->prereg, 32);
    fx->input.questions = fx->q;
    fx->input.question_count = 20u;
    fx->input.h0_window_n = 20u;
    fx->input.h0_min_samples = 20u;
}

static bool fm_pilot_arm_gain_ok(
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *a,
    int64_t total_gain, int64_t split_gain)
{
    return a->total.available && a->total.gain_mnat == total_gain &&
        a->calibration.gain_mnat == split_gain &&
        a->heldout.gain_mnat == split_gain &&
        a->has_generalization_gap && a->generalization_gap_mnat == 0;
}

static bool fm_pilot_arm_ratio_ok(
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *a,
    bool expect_has, int64_t expect_val)
{
    if (!expect_has) return !a->total.has_gain_per_micro_usd_e6;
    return a->total.has_gain_per_micro_usd_e6 &&
        a->total.gain_per_micro_usd_e6 == expect_val;
}

static int fm_test_pilot_golden_header(
    const struct vcs_zcode_forecast_pilot_report_v1 *g,
    enum vcs_zcode_forecast_error err)
{
    int failures = 0;
    bool hdr_ok = err == VCS_ZCODE_FORECAST_OK && g->advisory_only &&
        !g->may_execute && !g->may_accept && !g->may_schedule && g->complete;
    bool cnt_ok = g->question_count == 20u && g->calibration_count == 10u &&
        g->heldout_count == 10u && g->h0_unavailable_count == 0u &&
        g->excluded_row_count == 0u;
    failures += fm_check("pilot-golden-20-advisory-and-split-counts",
                         hdr_ok && cnt_ok);
    return failures;
}

static bool fm_pilot_golden_elim_ok(
    const struct vcs_zcode_forecast_pilot_report_v1 *g)
{
    return g->has_eliminated_inference &&
        g->eliminated_inference_count == 2u &&
        g->has_eliminated_inference_cost &&
        g->eliminated_inference_micro_usd == 4000u &&
        g->has_avoided_recomputation &&
        g->avoided_recomputation_count == 3u &&
        g->duplicate_actions_count == 2u;
}

static int fm_test_pilot_golden_and_invariance(
    struct fm_pilot_fixture *fx,
    struct vcs_zcode_forecast_pilot_report_v1 *golden_out)
{
    int failures = 0;
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_pilot_measure(&fx->input, golden_out);
    failures += fm_test_pilot_golden_header(golden_out, err);

    const struct vcs_zcode_forecast_pilot_arm_report_v1 *det =
        &golden_out->arms[VCS_ZCODE_FORECAST_PILOT_ARM_DETERMINISTIC];
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *ret =
        &golden_out->arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL];
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *sng =
        &golden_out->arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL];
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *mul =
        &golden_out->arms[VCS_ZCODE_FORECAST_PILOT_ARM_MULTI_MODEL];
    failures += fm_check(
        "pilot-golden-20-exact-gains-and-zero-gap",
        fm_pilot_arm_gain_ok(det, 0, 0) &&
        fm_pilot_arm_gain_ok(ret, 13860, 6930) &&
        fm_pilot_arm_gain_ok(sng, 13860, 6930) &&
        fm_pilot_arm_gain_ok(mul, 13860, 6930) &&
        mul->min_cluster_count == 2u && mul->min_n_eff_bp > 10000u);

    bool ratio_ok = fm_pilot_arm_ratio_ok(det, false, 0) &&
        fm_pilot_arm_ratio_ok(ret, true, 770000) &&
        fm_pilot_arm_ratio_ok(sng, true, 346500) &&
        fm_pilot_arm_ratio_ok(mul, true, 231000);
    failures += fm_check("pilot-golden-20-exact-ratios-and-eliminations",
                         ratio_ok && fm_pilot_golden_elim_ok(golden_out));

    struct vcs_zcode_forecast_pilot_question_v1 perm[20];
    for (size_t i = 0; i < 20u; i++) perm[i] = fx->q[(19u - i + 7u) % 20u];
    struct vcs_zcode_forecast_pilot_input_v1 perm_in = fx->input;
    perm_in.questions = perm;
    struct vcs_zcode_forecast_pilot_report_v1 perm_rep;
    memset(&perm_rep, 0x5a, sizeof(perm_rep));
    failures += fm_check(
        "pilot-order-permutation-byte-identical",
        vcs_zcode_forecast_pilot_measure(&perm_in, &perm_rep) ==
            VCS_ZCODE_FORECAST_OK &&
        memcmp(golden_out, &perm_rep, sizeof(perm_rep)) == 0);
    return failures;
}

static bool fm_pilot_refuses_binding(
    const struct vcs_zcode_forecast_pilot_input_v1 *in)
{
    struct vcs_zcode_forecast_pilot_report_v1 rep, zero = {0};
    memset(&rep, 0xa5, sizeof(rep));
    return vcs_zcode_forecast_pilot_measure(in, &rep) ==
        VCS_ZCODE_FORECAST_BINDING && memcmp(&rep, &zero, sizeof(rep)) == 0;
}

static int fm_test_pilot_refusals(void)
{
    int failures = 0;
    struct fm_pilot_fixture fx;
    struct vcs_zcode_forecast_pilot_report_v1 rep;

    fm_pilot_build_golden(&fx);
    for (size_t i = 0; i < 20u; i++) {
        fx.multi_fc[i][1].provenance = fx.multi_fc[i][0].provenance;
        (void)vcs_zcode_forecast_root(&fx.multi_fc[i][1].forecast,
                                      fx.multi_fc[i][1].provenance.forecast_root);
    }
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *mm =
        &rep.arms[VCS_ZCODE_FORECAST_PILOT_ARM_MULTI_MODEL];
    failures += fm_check(
        "pilot-cloned-multimodel-unavailable",
        vcs_zcode_forecast_pilot_measure(&fx.input, &rep) ==
            VCS_ZCODE_FORECAST_OK && !rep.complete &&
        mm->min_cluster_count == 1u && mm->min_n_eff_bp == 10000u &&
        !mm->complete && !mm->total.available);

    fm_pilot_build_golden(&fx);
    memcpy(fx.q[1].subject_root, fx.q[0].subject_root, 32);
    memcpy(fx.q[1].resolved_basis_root, fx.q[0].resolved_basis_root, 32);
    memcpy(fx.q[1].outcome.subject_root, fx.q[0].subject_root, 32);
    memcpy(fx.q[1].outcome.resolved_basis_root, fx.q[0].resolved_basis_root, 32);
    fm_pilot_fill_item(&fx.ret_fc[1], &fx.q[1], 0u, 5090, 5220,
                       "ret-dup", 0x11, 0x21, 0x31, "retrieval-v1");
    fm_pilot_fill_item(&fx.single_fc[1], &fx.q[1], 0u, 5090, 5220,
                       "sng-dup", 0x12, 0x22, 0x32, "single-v1");
    fm_pilot_fill_item(&fx.multi_fc[1][0], &fx.q[1], 0u, 5090, 5220,
                       "mul-dup-a", 0x13, 0x23, 0x33, "model-alpha");
    fm_pilot_fill_item(&fx.multi_fc[1][1], &fx.q[1], 0u, 5090, 5220,
                       "mul-dup-b", 0x14, 0x24, 0x34, "model-beta");
    failures += fm_check("pilot-duplicate-question-refused-and-zeroed",
                         fm_pilot_refuses_binding(&fx.input));

    bool all_refused = true;
    fm_pilot_build_golden(&fx);
    fx.q[3].preregistration_root[0] ^= 0xffu;
    all_refused = all_refused && fm_pilot_refuses_binding(&fx.input);
    fm_pilot_build_golden(&fx);
    fx.ret_fc[4].forecast.focus_root[0] ^= 0xffu;
    all_refused = all_refused && fm_pilot_refuses_binding(&fx.input);
    fm_pilot_build_golden(&fx);
    fx.single_fc[4].forecast.story_graph_root[0] ^= 0xffu;
    all_refused = all_refused && fm_pilot_refuses_binding(&fx.input);
    fm_pilot_build_golden(&fx);
    fx.multi_fc[4][0].forecast.attention_bid_root[0] ^= 0xffu;
    all_refused = all_refused && fm_pilot_refuses_binding(&fx.input);
    fm_pilot_build_golden(&fx);
    fx.q[4].outcome.evidence_root[0] ^= 0xffu;
    all_refused = all_refused && fm_pilot_refuses_binding(&fx.input);
    failures += fm_check("pilot-mutated-bindings-refused-and-zeroed",
                         all_refused);
    return failures;
}

static int fm_test_pilot_exclusions(void)
{
    int failures = 0;
    struct fm_pilot_fixture fx;
    struct vcs_zcode_forecast_pilot_report_v1 rep;
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *ret =
        &rep.arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL];
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *sng =
        &rep.arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL];

    fm_pilot_build_golden(&fx);
    fx.q[5].arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL].evidence_receipt_unix =
        fx.ret_fc[5].forecast.created_unix;
    failures += fm_check(
        "pilot-posthoc-retrieval-excluded-and-nulls-affected-split",
        vcs_zcode_forecast_pilot_measure(&fx.input, &rep) ==
            VCS_ZCODE_FORECAST_OK && !rep.complete &&
        ret->excluded_post_hoc_count == 1u && !ret->total.available &&
        !ret->has_generalization_gap &&
        (ret->calibration.available != ret->heldout.available));

    fm_pilot_build_golden(&fx);
    fx.single_fc[6].forecast.created_unix = fx.q[6].event_start_unix;
    (void)vcs_zcode_forecast_root(&fx.single_fc[6].forecast,
                                  fx.single_fc[6].provenance.forecast_root);
    bool ph_ok = vcs_zcode_forecast_pilot_measure(&fx.input, &rep) ==
        VCS_ZCODE_FORECAST_OK && !rep.complete &&
        sng->excluded_post_hoc_count == 1u && !sng->total.available;

    fm_pilot_build_golden(&fx);
    fx.single_fc[7].forecast.horizon_unix = fx.q[7].outcome.resolved_unix - 1;
    (void)vcs_zcode_forecast_root(&fx.single_fc[7].forecast,
                                  fx.single_fc[7].provenance.forecast_root);
    bool exp_ok = vcs_zcode_forecast_pilot_measure(&fx.input, &rep) ==
        VCS_ZCODE_FORECAST_OK && !rep.complete &&
        sng->excluded_expired_count == 1u && !sng->total.available;
    failures += fm_check("pilot-posthoc-and-expired-forecasts-excluded",
                         ph_ok && exp_ok);
    return failures;
}

static int fm_test_pilot_missing_and_overflow(void)
{
    int failures = 0;
    struct fm_pilot_fixture fx;
    struct vcs_zcode_forecast_pilot_report_v1 rep, zero = {0};
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *ret =
        &rep.arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL];
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *sng =
        &rep.arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL];

    fm_pilot_build_golden(&fx);
    fx.q[3].arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL].usage.has_cost = false;
    bool miss_cost_ret = vcs_zcode_forecast_pilot_measure(&fx.input, &rep) ==
        VCS_ZCODE_FORECAST_OK && !ret->total.has_cost_total &&
        !ret->total.has_gain_per_micro_usd_e6;

    fm_pilot_build_golden(&fx);
    fx.q[0].arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL].usage.has_cost =
        false;
    bool miss_elim_cost = vcs_zcode_forecast_pilot_measure(&fx.input, &rep) ==
        VCS_ZCODE_FORECAST_OK && rep.has_eliminated_inference &&
        !rep.has_eliminated_inference_cost &&
        !sng->total.has_gain_per_micro_usd_e6;

    fm_pilot_build_golden(&fx);
    fx.q[2].arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL].usage.has_invocations =
        false;
    bool miss_inv = vcs_zcode_forecast_pilot_measure(&fx.input, &rep) ==
        VCS_ZCODE_FORECAST_OK && !rep.has_eliminated_inference &&
        !rep.has_eliminated_inference_cost;
    failures += fm_check(
        "pilot-missing-cost-or-invocation-never-substitutes-zero",
        miss_cost_ret && miss_elim_cost && miss_inv);

    fm_pilot_build_golden(&fx);
    fx.q[0].arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL].usage.cost_micro_usd =
        UINT64_MAX - 10u;
    fx.q[1].arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL].usage.cost_micro_usd =
        20u;
    memset(&rep, 0xa5, sizeof(rep));
    failures += fm_check(
        "pilot-cost-sum-overflow-checked-and-zeroed",
        vcs_zcode_forecast_pilot_measure(&fx.input, &rep) ==
            VCS_ZCODE_FORECAST_OVERFLOW &&
        strcmp(vcs_zcode_forecast_error_string(VCS_ZCODE_FORECAST_OVERFLOW),
               "overflow") == 0 &&
        memcmp(&rep, &zero, sizeof(rep)) == 0);
    return failures;
}

struct fm_split_key {
    size_t idx;
    uint8_t hash[32];
};

static int fm_cmp_split_key(const void *a, const void *b)
{
    const struct fm_split_key *ka = (const struct fm_split_key *)a;
    const struct fm_split_key *kb = (const struct fm_split_key *)b;
    return memcmp(ka->hash, kb->hash, 32);
}

static void fm_pilot_assign_asymmetric_single(
    struct fm_pilot_fixture *fx, const struct fm_split_key keys[20],
    bool cal_perfect)
{
    for (size_t rank = 0; rank < 20u; rank++) {
        size_t i = keys[rank].idx;
        bool is_cal = rank < 10u;
        bool perfect = is_cal ? cal_perfect : !cal_perfect;
        bool truth = (i % 2u) == 0u;
        uint16_t p = perfect ? (truth ? 10000u : 0u) : 5000u;
        int64_t fc_t = fx->q[i].event_start_unix - 10;
        int64_t hor_t = fx->q[i].outcome.resolved_unix + 100;
        fm_pilot_fill_item(&fx->single_fc[i], &fx->q[i], p, fc_t, hor_t,
                           "single-asym", 0x12, 0x22, 0x32, "single-v1");
    }
}

static void fm_pilot_compute_split_keys(
    const struct fm_pilot_fixture *fx, struct fm_split_key keys[20])
{
    static const char domain[] = VCS_ZCODE_FORECAST_PILOT_SPLIT_DOMAIN;
    for (size_t i = 0; i < 20u; i++) {
        keys[i].idx = i;
        struct sha3_256_ctx sha;
        sha3_256_init(&sha);
        sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
        sha3_256_write(&sha, fx->prereg, 32);
        sha3_256_write(&sha, fx->q[i].subject_root, 32);
        sha3_256_write(&sha, fx->q[i].resolved_basis_root, 32);
        sha3_256_finalize(&sha, keys[i].hash);
    }
    qsort(keys, 20u, sizeof(keys[0]), fm_cmp_split_key);
}

static bool fm_pilot_asym_arm_ok(
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *s,
    int64_t cal_mean, int64_t held_mean, int64_t expect_gap)
{
    return s->total.gain_mnat == 6930 &&
        s->calibration.mean_gain_mnat == cal_mean &&
        s->heldout.mean_gain_mnat == held_mean &&
        s->has_generalization_gap && s->generalization_gap_mnat == expect_gap;
}

static int fm_test_pilot_asymmetric_gap(
    const struct vcs_zcode_forecast_pilot_report_v1 *golden)
{
    int failures = 0;
    struct fm_pilot_fixture fx;
    fm_pilot_build_golden(&fx);
    struct fm_split_key keys[20];
    fm_pilot_compute_split_keys(&fx, keys);

    struct vcs_zcode_forecast_pilot_report_v1 rep_pos, rep_neg;
    fm_pilot_assign_asymmetric_single(&fx, keys, true);
    bool pos_ok = vcs_zcode_forecast_pilot_measure(&fx.input, &rep_pos) ==
        VCS_ZCODE_FORECAST_OK &&
        fm_pilot_asym_arm_ok(
            &rep_pos.arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL],
            693, 0, 693);

    fm_pilot_assign_asymmetric_single(&fx, keys, false);
    bool neg_ok = vcs_zcode_forecast_pilot_measure(&fx.input, &rep_neg) ==
        VCS_ZCODE_FORECAST_OK &&
        fm_pilot_asym_arm_ok(
            &rep_neg.arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL],
            0, 693, -693);
    bool roots_ok =
        memcmp(rep_pos.split_manifest_root, golden->split_manifest_root, 32) == 0 &&
        memcmp(rep_neg.split_manifest_root, golden->split_manifest_root, 32) == 0;
    failures += fm_check("pilot-asymmetric-calibration-vs-heldout-gap-exact",
                         pos_ok && neg_ok && roots_ok);
    return failures;
}

static int fm_test_pilot_excluded_cost_and_overcap_alias(void)
{
    int failures = 0;
    struct fm_pilot_fixture fx;
    struct vcs_zcode_forecast_pilot_report_v1 rep;
    fm_pilot_build_golden(&fx);
    fx.q[5].arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL].evidence_receipt_unix =
        fx.ret_fc[5].forecast.created_unix;
    fx.q[5].arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL].usage.cost_micro_usd =
        UINT64_MAX;
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *ret =
        &rep.arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL];
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *sng =
        &rep.arms[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL];
    bool excl_ret_ok = vcs_zcode_forecast_pilot_measure(&fx.input, &rep) ==
        VCS_ZCODE_FORECAST_OK && !rep.complete &&
        ret->excluded_post_hoc_count == 1u && !ret->total.available &&
        sng->complete && sng->total.gain_mnat == 13860;

    fm_pilot_build_golden(&fx);
    for (size_t i = 0; i < 20u; i++) {
        fx.multi_fc[i][1].provenance = fx.multi_fc[i][0].provenance;
        (void)vcs_zcode_forecast_root(&fx.multi_fc[i][1].forecast,
                                      fx.multi_fc[i][1].provenance.forecast_root);
        fx.q[i].arms[VCS_ZCODE_FORECAST_PILOT_ARM_MULTI_MODEL]
            .usage.cost_micro_usd = UINT64_MAX;
    }
    const struct vcs_zcode_forecast_pilot_arm_report_v1 *mul =
        &rep.arms[VCS_ZCODE_FORECAST_PILOT_ARM_MULTI_MODEL];
    bool excl_mul_ok = vcs_zcode_forecast_pilot_measure(&fx.input, &rep) ==
        VCS_ZCODE_FORECAST_OK && !rep.complete &&
        mul->excluded_echo_count == 20u && sng->complete;
    failures += fm_check("pilot-excluded-row-max-cost-does-not-overflow",
                         excl_ret_ok && excl_mul_ok);

    union {
        struct vcs_zcode_forecast_pilot_question_v1 q[65];
        struct {
            uint8_t prefix[64u * sizeof(struct vcs_zcode_forecast_pilot_question_v1)];
            struct vcs_zcode_forecast_pilot_report_v1 rep;
        } tail;
    } overcap;
    struct vcs_zcode_forecast_pilot_report_v1 sentinel;
    memset(&overcap, 0, sizeof(overcap));
    memset(&sentinel, 0x5c, sizeof(sentinel));
    overcap.tail.rep = sentinel;
    struct vcs_zcode_forecast_pilot_input_v1 oc_in = {
        .questions = overcap.q,
        .question_count = 65u,
    };
    memset(oc_in.preregistration_root, 0x33, 32);
    failures += fm_check(
        "pilot-overcap-tail-alias-refuses-without-write",
        vcs_zcode_forecast_pilot_measure(&oc_in, &overcap.tail.rep) ==
            VCS_ZCODE_FORECAST_ALIAS &&
        memcmp(&overcap.tail.rep, &sentinel, sizeof(sentinel)) == 0);
    return failures;
}

static int fm_test_pilot_measurement_loop(void)
{
    int failures = 0;
    struct fm_pilot_fixture fx;
    struct vcs_zcode_forecast_pilot_report_v1 golden;
    fm_pilot_build_golden(&fx);
    failures += fm_test_pilot_golden_and_invariance(&fx, &golden);
    failures += fm_test_pilot_asymmetric_gap(&golden);
    failures += fm_test_pilot_refusals();
    failures += fm_test_pilot_exclusions();
    failures += fm_test_pilot_missing_and_overflow();
    failures += fm_test_pilot_excluded_cost_and_overcap_alias();
    return failures;
}

int test_zcode_forecast_market(void)
{
    printf("Testing passive advisory forecast market (Slice 48 + Slice 71)...\n");
    int failures = 0;
    failures += fm_test_domains_and_ex_ante();
    failures += fm_test_provenance_wire_and_cas();
    failures += fm_test_echo_chamber_kish_neff();
    failures += fm_test_causal_baselines();
    failures += fm_test_review_hardening_unit();
    failures += fm_test_cli_end_to_end();
    failures += fm_test_pilot_measurement_loop();
    if (failures == 0)
        printf("All zcode_forecast_market tests passed!\n");
    return failures;
}

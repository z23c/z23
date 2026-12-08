/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: prove the seven RFC v3 engines compose across four volunteers. */
#include "test/test_core.h"
#include "test/windows_compat.h"
#include "base/hex.h"
#include "command/native_contrib_impact_delta.h"
#include "command/native_contrib_lesson_memory.h"
#include "command/native_contrib_mission_catalog.h"
#include "command/native_contrib_roi_freshness.h"
#include "command/native_contrib_role_market.h"
#include "command/native_contrib_verify_sandbox.h"
#include "command/native_dev_contrib_brief.h"
#include "sha3/sha3.h"
#include <string.h>
static const char *const k_own[] = {"src/demo/foo.c"};
static const char k_rel[] = "src/demo/foo.c";
static const char k_errtxt[] = "src/demo/foo.c:8: error: O_NOFOLLOW undeclared (first use)\n";
static int fw_bad(const char *why)
{ printf("flywheel: %s\n", why); return 0; }
static void fw_fill(char *dst, size_t n, char c)
{ size_t i; for (i = 0; i < n; i++) dst[i] = c; dst[n] = '\0'; }
static int fw_join(char *out, size_t cap, const char *dir, const char *rel)
{ int n = snprintf(out, cap, "%s/%s", dir, rel); return n > 0 && (size_t)n < cap; }
static int fw_mkdir(const char *path) {
#if defined(_WIN32)
    return _mkdir(path) == 0 || errno == EEXIST;
#else
    return mkdir(path, 0700) == 0 || errno == EEXIST;
#endif
}
static int fw_bytes(const char *path, const char *text) {
    FILE *f = fopen(path, "wb");
    size_t n, w;
    if (!f) return 0;
    n = strlen(text);
    w = fwrite(text, 1, n, f);
    if (fclose(f) != 0) return 0;
    return w == n; }
static int fw_sha(const char *path, char hex[65]) {
    unsigned char buf[4096], dig[32];
    FILE *f = fopen(path, "rb");
    size_t n;
    memset(buf, 0, sizeof buf);
    memset(dig, 0, sizeof dig);
    if (!f) return 0;
    n = fread(buf, 1, sizeof buf, f);
    if (fclose(f) != 0 || n == 0 || n == sizeof buf) return 0;
    zcl_sha3_256(buf, n, dig);
    zcl_hex_encode(dig, sizeof dig, hex);
    return 1; }
static void fw_rm(const char *dir) {
    char p[PATH_MAX];
    if (!dir || !dir[0]) return;
    if (fw_join(p, sizeof p, dir, k_rel)) unlink(p);
    if (fw_join(p, sizeof p, dir, "src/demo")) rmdir(p);
    if (fw_join(p, sizeof p, dir, "src")) rmdir(p);
    rmdir(dir); }
static int fw_policy(void) {
    struct zcl_contrib_mission_spec specs[4], cpu[4];
    struct zcl_contrib_compiled_mission_plan plan;
    uint8_t denied[ZCL_CONTRIB_AREA_COUNT];
    size_t n = 0, cn = 0, lead = 0, i;
    uint32_t sum = 0, roles = 1, tokens = 1;
    char err[64];
    memset(specs, 0, sizeof specs);
    memset(cpu, 0, sizeof cpu);
    memset(&plan, 0, sizeof plan);
    memset(denied, 0, sizeof denied);
    err[0] = '\0';
    if (!zcl_contrib_mission_parse_spec(
            "windows-exe:60,fresh-sync-2x:40", specs, 4, &n, err, sizeof err))
        return fw_bad("parse");
    if (n != 2 || specs[0].share_bps != 6000 || specs[1].share_bps != 4000)
        return fw_bad("shares");
    denied[ZCL_CONTRIB_AREA_DOCS_CLAIMS] = 1;
    if (!zcl_contrib_mission_compile(specs, n, ZCL_CONTRIB_ROLE_MASK_ALL,
                                    denied, &plan, err, sizeof err))
        return fw_bad("compile");
    for (i = 0; i < ZCL_CONTRIB_AREA_COUNT; i++) {
        sum += plan.area_weights_bps[i];
        if (plan.area_weights_bps[i] > plan.area_weights_bps[lead]) lead = i;
    }
    if (sum != 10000u) return fw_bad("sum");
    if (lead != (size_t)ZCL_CONTRIB_AREA_WIN32_PORTABILITY) return fw_bad("lead");
    if (plan.area_weights_bps[ZCL_CONTRIB_AREA_DOCS_CLAIMS] != 0)
        return fw_bad("docs");
    if (!zcl_contrib_preset_resolve("cpu-only", cpu, 4, &cn, &roles, &tokens,
                                   err, sizeof err))
        return fw_bad("preset");
    if (tokens != 0u || roles != ZCL_CONTRIB_ROLE_MASK_PURE_CPU)
        return fw_bad("cpu");
    return 1; }
static int fw_prepare(char *dir) {
    char path[PATH_MAX];
    if (!test_mkdtemp(dir, PATH_MAX, "fw3")) return fw_bad("mkdtemp");
    if (!fw_join(path, sizeof path, dir, "src") || !fw_mkdir(path))
        return fw_bad("src");
    if (!fw_join(path, sizeof path, dir, "src/demo") || !fw_mkdir(path))
        return fw_bad("demo");
    if (!fw_join(path, sizeof path, dir, k_rel) || !fw_bytes(path, "int ready;\n"))
        return fw_bad("write");
    return 1; }
static int fw_pin_ok(const char *dir, struct zcl_contrib_file_pin *pin) {
    char path[PATH_MAX], hex[65];
    struct zcl_contrib_freshness_report rep;
    memset(pin, 0, sizeof *pin);
    memset(&rep, 0, sizeof rep);
    memset(hex, 0, sizeof hex);
    if (!fw_join(path, sizeof path, dir, k_rel) || !fw_sha(path, hex)) return 0;
    snprintf(pin->rel_path, sizeof pin->rel_path, "%s", k_rel);
    snprintf(pin->expected_blob_sha3_hex, sizeof pin->expected_blob_sha3_hex,
             "%s", hex);
    if (!zcl_contrib_check_freshness(dir, pin, 1, "", "", &rep)) return 0;
    if (!rep.fresh || rep.files_checked != 1u) return 0;
    return rep.first_drifted_index == SIZE_MAX; }
static int fw_roi_open(void) {
    struct zcl_contrib_contention_state st;
    const char *owned[1];
    uint32_t roi;
    memset(&st, 0, sizeof st);
    owned[0] = k_rel;
    if (!zcl_contrib_eval_contention(owned, 1, NULL, 0, 0u, 1700000000, &st))
        return 0;
    if (st.active_patch_claims != 0u || st.active_verify_claims != 0u) return 0;
    if (st.contention_penalty_bps != 0u || st.patch_lease_blocked) return 0;
    if (!st.verify_slot_available) return 0;
    roi = zcl_contrib_compute_roi_score(ZCL_NEEDLE_WIN32_EXE_BLOCKER, 10000u,
                                       5000u, 2000u, st.contention_penalty_bps);
    return roi > 0u; }
static int fw_drift(const char *dir, const struct zcl_contrib_file_pin *pin) {
    char path[PATH_MAX];
    struct zcl_contrib_freshness_report rep;
    memset(&rep, 0, sizeof rep);
    if (!fw_join(path, sizeof path, dir, k_rel)) return 0;
    if (!fw_bytes(path, "int drifted;\n")) return 0;
    if (zcl_contrib_check_freshness(dir, pin, 1, "", "", &rep)) return 0;
    return !rep.fresh && rep.first_drifted_index == 0u; }
static int fw_fresh(const char *dir) {
    struct zcl_contrib_file_pin pin;
    if (!fw_pin_ok(dir, &pin)) return fw_bad("pin");
    if (!fw_roi_open()) return fw_bad("roi");
    if (!fw_drift(dir, &pin)) return fw_bad("drift");
    return 1; }
static int fw_guard(char *guard, size_t cap) {
    struct zcl_contrib_lesson_v1 cat[ZCL_LESSON_COUNT];
    size_t got, n = 0;
    enum zcl_contrib_lesson_code code;
    memset(cat, 0, sizeof cat);
    memset(guard, 0, cap);
    code = zcl_contrib_lesson_fingerprint(k_errtxt, strlen(k_errtxt));
    if (code != ZCL_LESSON_WIN32_POSIX_O_NOFOLLOW) return 0;
    got = zcl_contrib_lesson_builtin_catalog(cat, ZCL_LESSON_COUNT);
    if (got < 10u) return 0;
    if (zcl_contrib_lesson_rank_score(&cat[0], "win32-portability", true) == 0)
        return 0;
    if (!zcl_contrib_lesson_format_top3(cat, got, "win32-portability", true,
                                       guard, cap, &n))
        return 0;
    return n > 0 && strstr(guard, "[GUARDRAIL-1]") != NULL; }
static int fw_brief(const char *dir) {
    struct zcl_contrib_brief_request req;
    struct zcl_contrib_brief_out out;
    char err[64], guard[544];
    memset(&req, 0, sizeof req);
    memset(&out, 0, sizeof out);
    err[0] = '\0';
    if (!fw_guard(guard, sizeof guard)) return fw_bad("guard");
    req.repo_root = dir;
    req.rel_path = k_rel;
    req.focus_start_line = 1;
    req.card_id = "fw-win32-1";
    req.area = "win32-portability";
    req.summary = "Clear one Win32 portability card";
    req.test_group = "contrib_v3_flywheel";
    if (!zcl_dev_contrib_brief_pack(&req, &out, err, sizeof err))
        return fw_bad("pack");
    if (out.bytes_written > ZCL_CONTRIB_BRIEF_MAX_BYTES) return fw_bad("size");
    if (out.bytes_written != strlen(out.text)) return fw_bad("len");
    if (strstr(out.text, "[GUARDRAIL-1]") == NULL) return fw_bad("brief g1");
    return 1; }
static int fw_diff(char *dst, size_t cap, const char *path, const char *extra,
                   const char *add) {
    int n = snprintf(dst, cap,
        "diff --git a/%s b/%s\n%s--- a/%s\n+++ b/%s\n@@ -1 +1,2 @@\n ctx\n+%s\n",
        path, path, extra, path, path, add);
    return n > 0 && (size_t)n < cap; }
static enum zcl_patch_gate_code fw_code(const char *diff) {
    struct zcl_patch_gate_report r;
    memset(&r, 0, sizeof r);
    (void)zcl_contrib_patch_gate_check(diff, strlen(diff), k_own, 1, &r);
    return r.code; }
static int fw_one(const char *path, const char *extra, const char *add,
                  enum zcl_patch_gate_code want, const char *why) {
    char buf[1024];
    if (!fw_diff(buf, sizeof buf, path, extra, add)) return fw_bad("fmt");
    if (fw_code(buf) != want) return fw_bad(why);
    return 1; }
static int fw_patch(void) {
    if (!fw_one(k_rel, "", "int win32_port_ok;", ZCL_PATCH_GATE_OK, "clean"))
        return 0;
    if (!fw_one("src/../foo.c", "", "int x;",
               ZCL_PATCH_GATE_DENY_UNOWNED_PATH, "traversal"))
        return 0;
    if (!fw_one("apps/other.c", "", "int x;",
               ZCL_PATCH_GATE_DENY_UNOWNED_PATH, "unowned"))
        return 0;
    if (!fw_one("core/sealed.c", "", "int x;",
               ZCL_PATCH_GATE_DENY_SEALED_CORE, "core"))
        return 0;
    if (!fw_one(k_rel, "GIT binary patch\n", "x",
               ZCL_PATCH_GATE_DENY_BINARY, "binary"))
        return 0;
    return 1; }
static int fw_plan(enum zcl_sandbox_os os, struct zcl_sandbox_plan *pl) {
    struct zcl_sandbox_spec sp;
    char err[64];
    memset(&sp, 0, sizeof sp);
    memset(pl, 0, sizeof *pl);
    err[0] = '\0';
    sp.os = os;
    sp.repo_ro_dir = "/repo/src";
    sp.scratch_rw_dir = "/scratch/work";
    sp.test_group = "contrib_v3_flywheel";
    sp.wall_timeout_s = 45;
    sp.mem_limit_mb = 512;
    return zcl_contrib_sandbox_build_plan(&sp, pl, err, sizeof err); }
static int fw_sand_text(const struct zcl_sandbox_plan *pl, const char *a,
                        const char *b, const char *why) {
    if (strstr(pl->profile_text, a) == NULL) return fw_bad(why);
    if (b && strstr(pl->profile_text, b) == NULL) return fw_bad(why);
    return 1; }
static int fw_sandbox(void) {
    struct zcl_sandbox_plan pl;
    if (!fw_plan(ZCL_SANDBOX_OS_LINUX, &pl)) return fw_bad("plan");
    if (!pl.network_denied || !pl.home_isolated) return fw_bad("iso");
    if (pl.wall_timeout_s != 45u || pl.mem_limit_mb != 512u) return fw_bad("lim");
    if (!fw_sand_text(&pl, "--unshare-all", "--mem-mb 512", "rlimit")) return 0;
    if (!fw_sand_text(&pl, "--timeout 45", NULL, "wall")) return 0;
    if (!fw_plan(ZCL_SANDBOX_OS_WIN32, &pl)) return fw_bad("win");
    if (!pl.network_denied || !pl.home_isolated) return fw_bad("winiso");
    if (!fw_sand_text(&pl, "NETWORK_DENIED=1",
                     "JOB_OBJECT_LIMIT_JOB_MEMORY=", "winrl"))
        return 0;
    return 1; }
static void fw_verify(struct zcl_rm_verify_receipt *v, const char *pk,
                      const char *prefix) {
    memset(v, 0, sizeof *v);
    snprintf(v->verifier_pubkey, sizeof v->verifier_pubkey, "%s", pk);
    snprintf(v->net_prefix, sizeof v->net_prefix, "%s", prefix);
    fw_fill(v->base_commit_oid, 40, 'a');
    fw_fill(v->diff_sha3_hex, 64, 'b');
    snprintf(v->test_group, sizeof v->test_group, "contrib_v3_flywheel");
    v->role_bit = ZCL_RM_ROLE_VERIFY_ONLY; }
static void fw_review(struct zcl_rm_review_receipt *r, const char *pk) {
    memset(r, 0, sizeof *r);
    snprintf(r->reviewer_pubkey, sizeof r->reviewer_pubkey, "%s", pk);
    snprintf(r->driver_family, sizeof r->driver_family, "hydrogen");
    fw_fill(r->diff_sha3_hex, 64, 'b');
    r->approved = true; }
static int fw_eval(const char *author, const struct zcl_rm_verify_receipt *vs,
                   size_t nv, const struct zcl_rm_review_receipt *rs, size_t nr,
                   struct zcl_rm_quorum_eval *ev) {
    char base[41], diff[65];
    fw_fill(base, 40, 'a');
    fw_fill(diff, 64, 'b');
    return zcl_rm_evaluate_quorum(author, "grok", base, diff,
                                  "contrib_v3_flywheel", false, vs, nv, rs, nr,
                                  ev) ? 1 : 0; }
static int fw_self(const char *k1) {
    struct zcl_rm_verify_receipt v;
    struct zcl_rm_review_receipt r;
    struct zcl_rm_quorum_eval ev;
    memset(&ev, 0, sizeof ev);
    fw_verify(&v, k1, "192.0.2.0/24");
    fw_review(&r, k1);
    if (!fw_eval(k1, &v, 1, &r, 1, &ev)) return fw_bad("self eval");
    if (ev.valid_cpu_pass_count != 0u || ev.has_non_author_review_approve)
        return fw_bad("self count");
    if (ev.stage == ZCL_RM_STAGE_READY_TO_LAND) return fw_bad("self ready");
    return 1; }
static int fw_hold(const char *k1, const struct zcl_rm_verify_receipt *vs,
                   size_t nv, const struct zcl_rm_review_receipt *rs, size_t nr,
                   uint32_t want) {
    struct zcl_rm_quorum_eval ev;
    memset(&ev, 0, sizeof ev);
    if (!fw_eval(k1, vs, nv, rs, nr, &ev)) return 0;
    if (ev.stage == ZCL_RM_STAGE_READY_TO_LAND) return 0;
    return ev.valid_cpu_pass_count == want; }
static int fw_ready(const char *k1, const char *k2, const char *k3,
                    const char *k4) {
    struct zcl_rm_verify_receipt vs[2];
    struct zcl_rm_review_receipt rv;
    struct zcl_rm_quorum_eval ev;
    memset(&ev, 0, sizeof ev);
    fw_verify(&vs[0], k2, "192.0.2.0/24");
    fw_verify(&vs[1], k3, "198.51.100.0/24");
    if (!fw_hold(k1, vs, 1, NULL, 0, 1u)) return fw_bad("one verify");
    if (!fw_hold(k1, vs, 2, NULL, 0, 2u)) return fw_bad("two verify");
    fw_review(&rv, k1);
    if (!fw_hold(k1, vs, 2, &rv, 1, 2u)) return fw_bad("author review");
    fw_review(&rv, k4);
    if (!fw_eval(k1, vs, 2, &rv, 1, &ev)) return fw_bad("ready eval");
    if (ev.stage != ZCL_RM_STAGE_READY_TO_LAND) return fw_bad("stage");
    if (ev.valid_cpu_pass_count != 2u || !ev.has_non_author_review_approve)
        return fw_bad("quorum");
    return 1; }
static int fw_lex_same(const char *a, const char *b) {
    char ha[65], hb[65];
    memset(ha, 0, sizeof ha);
    memset(hb, 0, sizeof hb);
    if (!zcl_c23_lex_fingerprint_sha3(a, strlen(a), ha)) return 0;
    if (!zcl_c23_lex_fingerprint_sha3(b, strlen(b), hb)) return 0;
    return strcmp(ha, hb) == 0; }
static int fw_lex_gate(void) {
    if (!fw_lex_same("int x;", "int  x;")) return fw_bad("ws");
    if (!fw_lex_same("int x;", "int /* n */ x;")) return fw_bad("comment");
    if (fw_lex_same("int x;", "int y;")) return fw_bad("real");
    return 1; }
static void fw_delta(struct zcl_contrib_impact_delta_v1 *d, const char *author,
                     const char *v0, const char *v1, const char *rev) {
    memset(d, 0, sizeof *d);
    fw_fill(d->verdict_id, 64, 'c');
    fw_fill(d->landed_commit_oid, 40, 'd');
    snprintf(d->mission_id, sizeof d->mission_id, "windows-exe");
    d->landed_at_unix = 1700000000;
    snprintf(d->author_pubkey, sizeof d->author_pubkey, "%s", author);
    snprintf(d->proposer_pubkey, sizeof d->proposer_pubkey, "%s", author);
    snprintf(d->verifier_pubkeys[0], 65, "%s", v0);
    snprintf(d->verifier_pubkeys[1], 65, "%s", v1);
    snprintf(d->reviewer_pubkey, sizeof d->reviewer_pubkey, "%s", rev);
    d->win32_cards_cleared = 1;
    d->assertions_added = 6;
    d->binary_bytes_delta = -312;
    d->sync_ms_delta = -18;
    d->attempt_number = 1;
    d->brief_bytes = 300;
    d->diff_bytes = 40;
    d->reported_tokens = 10;
    d->base_impact_pts = 100; }
static int fw_impact(const char *author, const char *v0, const char *v1,
                     const char *rev) {
    struct zcl_contrib_impact_delta_v1 d;
    struct zcl_contrib_profile_v3 p;
    const char *ids[1];
    uint32_t totals[1], floor;
    memset(&p, 0, sizeof p);
    ids[0] = "windows-exe";
    totals[0] = 20;
    fw_delta(&d, author, v0, v1, rev);
    d.c_lex_changed = 0;
    if (!zcl_contrib_delta_finalize(&d) || d.weighted_impact_pts != 0u)
        return fw_bad("churn");
    d.c_lex_changed = 1;
    if (!zcl_contrib_delta_finalize(&d) || d.weighted_impact_pts == 0u)
        return fw_bad("delta");
    floor = zcl_contrib_effective_tokens(d.reported_tokens, 300u, 40u, 1);
    if (floor <= d.reported_tokens || d.effective_tokens != floor)
        return fw_bad("floor");
    if (!zcl_contrib_profile_v3_reduce(&d, 1, author, ids, totals, 1,
                                      1700000000, &p))
        return fw_bad("reduce");
    if (p.win32_cards_cleared != 1u || p.assertions_added != 6)
        return fw_bad("phys");
    if (p.binary_bytes_delta != -312 || p.sync_ms_delta != -18)
        return fw_bad("lean");
    return 1; }
static void fw_keys(char k1[65], char k2[65], char k3[65], char k4[65]) {
    fw_fill(k1, 64, '1');
    fw_fill(k2, 64, '2');
    fw_fill(k3, 64, '3');
    fw_fill(k4, 64, '4'); }
static int t_flywheel_golden(void) {
    int failures = 0;
    char dir[PATH_MAX], k1[65], k2[65], k3[65], k4[65];
    dir[0] = '\0';
    fw_keys(k1, k2, k3, k4);
    TEST_CASE("full 4-actor golden flywheel") {
        ASSERT(fw_policy() == 1);
        ASSERT(fw_prepare(dir) == 1);
        ASSERT(fw_fresh(dir) == 1);
        ASSERT(fw_brief(dir) == 1);
        ASSERT(fw_patch() == 1);
        ASSERT(fw_sandbox() == 1);
        ASSERT(fw_self(k1) == 1);
        ASSERT(fw_ready(k1, k2, k3, k4) == 1);
        ASSERT(fw_lex_gate() == 1);
        ASSERT(fw_impact(k1, k2, k3, k4) == 1);
    } TEST_END
    fw_rm(dir);
    return failures; }
static int fw_seed_seq(const char *key, uint64_t *seq) {
    uint64_t i;
    for (i = 0; i < 400u; i++) {
        if (zcl_rm_canary_schedule(key, i) == ZCL_RM_CANARY_SEEDED_FAIL) {
            *seq = i;
            return 1;
        }
    }
    return 0; }
static int t_flywheel_canary(void) {
    int failures = 0;
    char k1[65], k2[65], k3[65], k4[65];
    uint64_t seq = 0;
    bool quarantine = false;
    uint32_t slashes = 0;
    struct zcl_rm_verify_receipt vs[2];
    struct zcl_rm_review_receipt rv;
    struct zcl_rm_quorum_eval ev;
    fw_keys(k1, k2, k3, k4);
    memset(&ev, 0, sizeof ev);
    TEST_CASE("seeded canary rubber stamp is quarantined") {
        ASSERT(fw_seed_seq(k2, &seq) == 1);
        ASSERT_EQ(zcl_rm_canary_schedule(k2, seq), ZCL_RM_CANARY_SEEDED_FAIL);
        ASSERT(zcl_rm_canary_audit_result(ZCL_RM_CANARY_SEEDED_FAIL, 0,
                                         &quarantine));
        ASSERT(quarantine);
        slashes += 1u;
        ASSERT_EQ(slashes, 1u);
        quarantine = false;
        ASSERT(zcl_rm_canary_audit_result(ZCL_RM_CANARY_SEEDED_FAIL, 1,
                                         &quarantine));
        ASSERT(!quarantine);
        fw_verify(&vs[0], k2, "192.0.2.0/24");
        vs[0].verifier_quarantined = true;
        fw_verify(&vs[1], k3, "198.51.100.0/24");
        fw_review(&rv, k4);
        ASSERT(fw_eval(k1, vs, 2, &rv, 1, &ev) == 1);
        ASSERT(ev.stage != ZCL_RM_STAGE_READY_TO_LAND);
        ASSERT_EQ(ev.valid_cpu_pass_count, 1u);
        vs[0].verifier_quarantined = false;
        ASSERT(fw_eval(k1, vs, 2, &rv, 1, &ev) == 1);
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_READY_TO_LAND);
    } TEST_END
    return failures; }
int test_contrib_v3_flywheel(void) {
    int failures = 0;
    failures += t_flywheel_golden();
    failures += t_flywheel_canary();
    printf("contrib_v3_flywheel: %s (%d)\n", failures ? "FAIL" : "OK", failures);
    return failures; }

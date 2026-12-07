/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pause, budget, breaker, yield, and rank proofs for one autopilot tick. */
#include "command/native_contrib_autopilot.h"
#include "command/native_contrib_init.h"
#include "test/test_core.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <dirent.h>
#include <unistd.h>
#else
#include <direct.h>
#endif

enum { AP_TPATH = 4096 };

struct ap_fix {
    char root[AP_TPATH];
    char state[AP_TPATH];
    char scratch[AP_TPATH];
    char driver[AP_TPATH];
    char marker[AP_TPATH];
    char me[65];
    char pin[65];
    struct zcl_contrib_worker_policy pol;
    struct zcl_contrib_budget_limits lim;
    struct zcl_contrib_autopilot_cfg cfg;
    int live;
};

static int join2(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    return n > 0 && (size_t)n < cap;
}

static int mk_dir(const char *path)
{
#if defined(_WIN32)
    if (_mkdir(path) != 0 && errno != EEXIST) return -1;
#else
    if (mkdir(path, 0700) != 0 && errno != EEXIST) return -1;
#endif
    return 0;
}

static int write_exec(const char *path, const char *body)
{
    char resolved[AP_TPATH];
    bool occupied = false;
    if (!zcl_contrib_init_write(path, body, strlen(body), true, &occupied,
                                resolved, sizeof resolved))
        return -1;
    return chmod(path, 0755) == 0 ? 0 : -1;
}

static void hex_fill(char *d, int n, char c)
{
    memset(d, c, (size_t)n);
    d[n] = '\0';
}

static void fill_pol(struct zcl_contrib_worker_policy *p, const char *pin)
{
    memset(p, 0, sizeof *p);
    memcpy(p->pinned_maintainers[0], pin, 65);
    p->pinned_count = 1;
    p->allowed_areas[0] = ZCL_CONTRIB_AREA_CLI_UX;
    p->allowed_area_count = 1;
    snprintf(p->allowed_path_globs[0], sizeof p->allowed_path_globs[0], "src/**");
    p->allowed_glob_count = 1;
    p->execution_mode = ZCL_CONTRIB_EXEC_FULL_LOCAL;
    p->max_est_tokens_per_job = 100000;
    p->max_walltime_s = 3600;
    p->daily_jobs_max = 8;
    snprintf(p->handle, sizeof p->handle, "slice7c");
}

static void lim_open(struct zcl_contrib_budget_limits *lim)
{
    memset(lim, 0, sizeof *lim);
    lim->max_jobs_per_day = 100;
    lim->max_tokens_per_day = 1000000;
    lim->max_driver_minutes_per_day = 1000;
    lim->max_submissions_per_hour = 100;
    lim->circuit_breaker_fails = 5;
}

static int fix_open(struct ap_fix *f, const char *tag)
{
    char body[1024];
    int n;
    memset(f, 0, sizeof *f);
    if (!test_mkdtemp(f->root, sizeof f->root, tag)) return -1;
    f->live = 1;
    if (!join2(f->state, sizeof f->state, f->root, "state")) return -1;
    if (!join2(f->scratch, sizeof f->scratch, f->root, "scratch")) return -1;
    if (!join2(f->driver, sizeof f->driver, f->root, "grok")) return -1;
    if (!join2(f->marker, sizeof f->marker, f->root, "ran")) return -1;
    if (mk_dir(f->state) != 0 || mk_dir(f->scratch) != 0) return -1;
    n = snprintf(body, sizeof body, "#!/bin/sh\nprintf ran > '%s'\nexit 0\n",
                 f->marker);
    if (n < 0 || (size_t)n >= sizeof body) return -1;
    if (write_exec(f->driver, body) != 0) return -1;
    hex_fill(f->me, 64, 'b');
    hex_fill(f->pin, 64, 'a');
    fill_pol(&f->pol, f->pin);
    lim_open(&f->lim);
    f->cfg.repo_root = f->root;
    f->cfg.state_dir = f->state;
    f->cfg.scratch_parent = f->scratch;
    f->cfg.claimant_pubkey = f->me;
    f->cfg.policy = &f->pol;
    f->cfg.limits = &f->lim;
    f->cfg.driver_override = "grok";
    f->cfg.driver_bin_override = f->driver;
    f->cfg.model_opt = "";
    f->cfg.timeout_ms = 20000;
    f->cfg.now_unix = 1700000000;
    return 0;
}

static void fix_drop(struct ap_fix *f)
{
    if (!f || !f->live) return;
    test_rm_rf(f->root);
    f->live = 0;
}

static int missing(const char *path)
{
    struct stat st;
    return stat(path, &st) != 0;
}

static int scratch_clean(const char *path)
{
#if defined(_WIN32)
    (void)path;
    return 1;
#else
    DIR *d = opendir(path);
    struct dirent *de;
    int n = 0;
    if (!d) return 0;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] != '.') n++;
    }
    closedir(d);
    return n == 0;
#endif
}

static int file_has(const char *path, const char *needle)
{
    char buf[8192];
    size_t n = 0;
    if (!zcl_contrib_init_read(path, buf, sizeof buf, &n, true)) return 0;
    return strstr(buf, needle) != NULL;
}

static int state_has(const struct ap_fix *f, const char *leaf, const char *needle)
{
    char path[AP_TPATH];
    if (!join2(path, sizeof path, f->state, leaf)) return 0;
    return file_has(path, needle);
}

static void fill_cand(struct zcl_contrib_autopilot_candidate *c,
                      const struct ap_fix *f, const char *id, int diff, int tokens)
{
    struct zcl_contrib_job *j = &c->job;
    memset(c, 0, sizeof *c);
    snprintf(j->card_id, sizeof j->card_id, "%s", id);
    j->area = ZCL_CONTRIB_AREA_CLI_UX;
    j->difficulty = (enum zcl_contrib_difficulty)diff;
    memset(j->base_commit, 'b', 40);
    snprintf(j->owned_paths[0], sizeof j->owned_paths[0], "src/owned.c");
    j->owned_path_count = 1;
    snprintf(j->test_group, sizeof j->test_group, "autopilot");
    j->offload_ok = true;
    j->lease_ttl_s = 3600;
    j->max_attempts = 2;
    j->est_tokens = tokens;
    snprintf(j->summary, sizeof j->summary, "slice 7c");
    snprintf(j->focus_ranges[0], sizeof j->focus_ranges[0], "src/owned.c:1-3");
    j->focus_count = 1;
    j->expires_at = 2000000000LL;
    hex_fill(c->need_post_id, 64, 'd');
    memcpy(c->maintainer_pubkey, f->pin, 65);
    c->need_created_at = f->cfg.now_unix - 30;
}

static int seed(const struct ap_fix *f, const char *outcome, int count)
{
    char path[AP_TPATH];
    int i;
    if (!join2(path, sizeof path, f->state, "telemetry.jsonl")) return -1;
    for (i = 0; i < count; i++) {
        struct zcl_contrib_telemetry_event ev;
        memset(&ev, 0, sizeof ev);
        ev.ts_unix = f->cfg.now_unix - 20;
        ev.state = ZCL_CFSM_COOLDOWN;
        snprintf(ev.outcome, sizeof ev.outcome, "%s", outcome);
        snprintf(ev.card_id, sizeof ev.card_id, "old");
        snprintf(ev.area, sizeof ev.area, "cli-ux");
        snprintf(ev.driver, sizeof ev.driver, "grok");
        ev.tokens_used = 1;
        ev.elapsed_s = 1;
        ev.turnaround_s = 1;
        if (!zcl_contrib_telemetry_append(path, &ev)) return -1;
    }
    return 0;
}

static int t_bad(void)
{
    struct ap_fix f;
    struct zcl_contrib_autopilot_result got;
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("autopilot rejects a missing result and an unsafe state dir") {
        ASSERT(fix_open(&f, "ap_bad") == 0);
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, NULL, 0, NULL) == ZCL_AP_TICK_ERROR);
        ASSERT(zcl_contrib_autopilot_tick(NULL, NULL, 0, &got) == ZCL_AP_TICK_ERROR);
        f.cfg.state_dir = "a/../b";
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, NULL, 0, &got) == ZCL_AP_TICK_ERROR);
        ASSERT_STR_EQ(got.reason, "bad_paths");
    } TEST_END
    fix_drop(&f);
    return failures;
}

static int t_pause(void)
{
    struct ap_fix f;
    struct zcl_contrib_autopilot_result got;
    char pause[AP_TPATH];
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("pause sentinel returns before any driver run") {
        ASSERT(fix_open(&f, "ap_pause") == 0);
        ASSERT(join2(pause, sizeof pause, f.state, "pause.sentinel"));
        ASSERT(zcl_contrib_pause_set(pause, false, "operator"));
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, NULL, 0, &got) == ZCL_AP_TICK_PAUSED);
        ASSERT(got.final_state == ZCL_CFSM_PAUSED);
        ASSERT(state_has(&f, "status.json", "\"state\":\"paused\""));
        ASSERT(state_has(&f, "status.json", "\"paused\":true"));
        ASSERT(missing(f.marker));
        ASSERT(scratch_clean(f.scratch));
    } TEST_END
    fix_drop(&f);
    return failures;
}

static int t_breaker(void)
{
    struct ap_fix f;
    struct zcl_contrib_autopilot_result got;
    struct zcl_contrib_autopilot_result again;
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("five local failures auto-pause and the next tick stays paused") {
        ASSERT(fix_open(&f, "ap_brk") == 0);
        ASSERT(seed(&f, "local_fail", 5) == 0);
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, NULL, 0, &got) ==
               ZCL_AP_TICK_CIRCUIT_BREAKER);
        ASSERT(state_has(&f, "pause.sentinel", "circuit_breaker"));
        ASSERT(state_has(&f, "status.json", "\"paused\":true"));
        ASSERT(missing(f.marker));
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, NULL, 0, &again) == ZCL_AP_TICK_PAUSED);
        ASSERT_STR_EQ(again.reason, "circuit_breaker");
    } TEST_END
    fix_drop(&f);
    return failures;
}

static int t_budget(void)
{
    struct ap_fix f;
    struct zcl_contrib_autopilot_result got;
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("a full 24h job budget cools down without invoking a driver") {
        ASSERT(fix_open(&f, "ap_bud") == 0);
        f.lim.max_jobs_per_day = 1;
        ASSERT(seed(&f, "submitted", 2) == 0);
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, NULL, 0, &got) ==
               ZCL_AP_TICK_BUDGET_COOLDOWN);
        ASSERT(got.cooldown_s > 0);
        ASSERT(got.final_state == ZCL_CFSM_COOLDOWN);
        ASSERT(state_has(&f, "status.json", "\"state\":\"cooldown\""));
        ASSERT(missing(f.marker));
        ASSERT(scratch_clean(f.scratch));
    } TEST_END
    fix_drop(&f);
    return failures;
}

static int t_yield(void)
{
    struct ap_fix f;
    struct zcl_contrib_autopilot_candidate cand;
    struct zcl_contrib_claim_candidate claim;
    struct zcl_contrib_autopilot_result got;
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("losing the 15s tie-break yields with zero tokens and no worktree") {
        ASSERT(fix_open(&f, "ap_yield") == 0);
        fill_cand(&cand, &f, "card-yield", ZCL_CONTRIB_DIFF_S, 40);
        memset(&claim, 0, sizeof claim);
        memcpy(claim.claim.card_id, cand.job.card_id, sizeof claim.claim.card_id);
        memcpy(claim.claim.need_post_id, cand.need_post_id, 65);
        memcpy(claim.claim.base_commit, cand.job.base_commit, 41);
        claim.claim.claim_seq = 1;
        claim.claim.lease_until = f.cfg.now_unix + 1000;
        hex_fill(claim.claimant_pubkey_hex, 64, 'c');
        claim.claim_created_at = f.cfg.now_unix - 15;
        cand.need_created_at = f.cfg.now_unix - 15;
        claim.active_leases_for_key = 0;
        claim.max_leases_for_key = 4;
        cand.claims = &claim;
        cand.claim_count = 1;
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, &cand, 1, &got) ==
               ZCL_AP_TICK_YIELDED_TIEBREAK);
        ASSERT(got.final_state == ZCL_CFSM_IDLE);
        ASSERT(state_has(&f, "telemetry.jsonl", "\"outcome\":\"yielded\""));
        ASSERT(state_has(&f, "telemetry.jsonl", "\"tokens_used\":0"));
        ASSERT(missing(f.marker));
        ASSERT(scratch_clean(f.scratch));
    } TEST_END
    fix_drop(&f);
    return failures;
}

static int t_rank(void)
{
    struct ap_fix f;
    struct zcl_contrib_autopilot_candidate cands[3];
    struct zcl_contrib_autopilot_result got;
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("dry run prefers a reservation, then S, then the smaller card id") {
        ASSERT(fix_open(&f, "ap_rank") == 0);
        f.cfg.dry_run = true;
        fill_cand(&cands[0], &f, "card-easy", ZCL_CONTRIB_DIFF_S, 1);
        fill_cand(&cands[1], &f, "card-late", ZCL_CONTRIB_DIFF_L, 9);
        memcpy(cands[1].job.reserved_for, f.me, 65);
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, cands, 2, &got) ==
               ZCL_AP_TICK_SUBMITTED);
        ASSERT_STR_EQ(got.reason, "dry_run");
        ASSERT_STR_EQ(got.card_id, "card-late");
        ASSERT(got.final_state == ZCL_CFSM_DONE);
        ASSERT(missing(f.marker));
        fix_drop(&f);
        ASSERT(fix_open(&f, "ap_lex") == 0);
        f.cfg.dry_run = true;
        fill_cand(&cands[0], &f, "card-m", ZCL_CONTRIB_DIFF_M, 1);
        fill_cand(&cands[1], &f, "card-z", ZCL_CONTRIB_DIFF_S, 50);
        fill_cand(&cands[2], &f, "card-a", ZCL_CONTRIB_DIFF_S, 50);
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, cands, 3, &got) ==
               ZCL_AP_TICK_SUBMITTED);
        ASSERT_STR_EQ(got.card_id, "card-a");
        ASSERT_STR_EQ(got.driver_used, "grok");
        ASSERT(state_has(&f, "status.json", "\"state\":\"done\""));
        ASSERT(missing(f.marker));
    } TEST_END
    fix_drop(&f);
    return failures;
}

int contrib_autopilot_cases(void)
{
    extern int contrib_autopilot_e2e(void);
    extern int contrib_autopilot_failover_cases(void);
    extern int contrib_driver_tier_cases(void);
    extern int contrib_live_board_cases(void);
    extern int contrib_from_node_cases(void);
    extern int contrib_autopilot_v2_cases(void);
    return t_bad() + t_pause() + t_breaker() + t_budget() + t_yield() + t_rank() +
           contrib_autopilot_e2e() + contrib_autopilot_failover_cases() +
           contrib_driver_tier_cases() +
           contrib_live_board_cases() + contrib_from_node_cases() +
           contrib_autopilot_v2_cases();
}

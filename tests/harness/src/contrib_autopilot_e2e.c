/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: one real git repo and a mock driver for the autopilot submit path. */
#include "test/test_core.h"

#if !defined(_WIN32)
#include "contrib_runner_e2e.h"
#include "command/native_contrib_autopilot.h"
#include "command/native_contrib_init.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static const char k_base[] = "int owned_ok(void) { return 1; }\n";
static const char k_happy[] =
    "#!/bin/sh\n"
    "cwd=\n"
    "while [ $# -gt 0 ]; do\n"
    "  if [ \"$1\" = \"--cwd\" ]; then cwd=$2; shift 2; else shift; fi\n"
    "done\n"
    "printf 'int owned_ok(void) { return 2; }\\n' > \"$cwd/src/owned.c\"\n";
static const char k_fail[] = "#!/bin/sh\nexit 1\n";

static int mode0600(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISREG(st.st_mode) && ((unsigned)st.st_mode & 0777u) == 0600u &&
           st.st_size > 0;
}

static int state_has(const char *state, const char *leaf, const char *needle)
{
    char path[PATH_MAX];
    char buf[8192];
    size_t n = 0;
    int wrote = snprintf(path, sizeof path, "%s/%s", state, leaf);
    if (wrote < 0 || (size_t)wrote >= sizeof path) return 0;
    if (!zcl_contrib_init_read(path, buf, sizeof buf, &n, true)) return 0;
    return strstr(buf, needle) != NULL;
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

static void fill_cfg(struct zcl_contrib_autopilot_cfg *cfg, const struct cr_fix *f,
                     const char *state, const char *me,
                     const struct zcl_contrib_worker_policy *pol,
                     const struct zcl_contrib_budget_limits *lim)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->repo_root = f->repo;
    cfg->state_dir = state;
    cfg->scratch_parent = f->scratch;
    cfg->claimant_pubkey = me;
    cfg->policy = pol;
    cfg->limits = lim;
    cfg->driver_override = "grok";
    cfg->driver_bin_override = f->driver;
    cfg->model_opt = "";
    cfg->timeout_ms = 20000;
    cfg->now_unix = 1700000000;
}

static void fill_cand(struct zcl_contrib_autopilot_candidate *c,
                      const struct zcl_contrib_job *job, const char *pin)
{
    memset(c, 0, sizeof *c);
    c->job = *job;
    memcpy(c->maintainer_pubkey, pin, 65);
}

static int t_submit(void)
{
    struct cr_fix f;
    struct zcl_contrib_worker_policy pol;
    struct zcl_contrib_budget_limits lim;
    struct zcl_contrib_job job;
    struct zcl_contrib_autopilot_cfg cfg;
    struct zcl_contrib_autopilot_candidate cand;
    struct zcl_contrib_autopilot_result got;
    char state[PATH_MAX];
    char me[65];
    char bundle[PATH_MAX];
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("autopilot exports a 0600 bundle and awaiting_verdict status") {
        ASSERT(cr_open(&f, "ap_ok") == 0);
        ASSERT(cr_init(&f, "src/owned.c", k_base) == 0);
        ASSERT(cr_join(f.driver, sizeof f.driver, f.root, "grok") == 0);
        ASSERT(cr_write_exec(f.driver, k_happy) == 0);
        ASSERT(cr_join(state, sizeof state, f.root, "state") == 0);
        cr_fill_pol(&pol, "src/**");
        cr_fill_job(&job, f.sha, "src/owned.c", "src/owned.c:1-3");
        cr_hex_fill(me, 64, 'b');
        lim_open(&lim);
        fill_cfg(&cfg, &f, state, me, &pol, &lim);
        fill_cand(&cand, &job, pol.pinned_maintainers[0]);
        ASSERT(zcl_contrib_autopilot_tick(&cfg, &cand, 1, &got) ==
               ZCL_AP_TICK_SUBMITTED);
        ASSERT_STR_EQ(got.card_id, "card-slice-6b");
        ASSERT_STR_EQ(got.driver_used, "grok");
        ASSERT_STR_EQ(got.reason, "submitted");
        ASSERT(got.attempts_used == 1);
        ASSERT(!got.preflight_repaired);
        ASSERT(got.final_state == ZCL_CFSM_AWAITING_VERDICT);
        ASSERT(cr_join(bundle, sizeof bundle, state, "card-slice-6b.bundle") == 0);
        ASSERT_STR_EQ(got.bundle_path, bundle);
        ASSERT(mode0600(got.bundle_path));
        ASSERT(strlen(got.bundle_sha256) == 64);
        ASSERT(state_has(state, "status.json", "\"state\":\"awaiting_verdict\""));
        ASSERT(state_has(state, "status.json", "\"consecutive_local_fails\":0,"));
        ASSERT(state_has(state, "telemetry.jsonl", "\"outcome\":\"submitted\""));
        ASSERT(cr_tree_ok(&f));
    } TEST_END
    cr_drop(&f);
    return failures;
}

static int t_fail(void)
{
    struct cr_fix f;
    struct zcl_contrib_worker_policy pol;
    struct zcl_contrib_budget_limits lim;
    struct zcl_contrib_job job;
    struct zcl_contrib_autopilot_cfg cfg;
    struct zcl_contrib_autopilot_candidate cand;
    struct zcl_contrib_autopilot_result got;
    char state[PATH_MAX];
    char me[65];
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("a local driver failure increments telemetry and drops the worktree") {
        ASSERT(cr_open(&f, "ap_fail") == 0);
        ASSERT(cr_init(&f, "src/owned.c", k_base) == 0);
        ASSERT(cr_join(f.driver, sizeof f.driver, f.root, "grok") == 0);
        ASSERT(cr_write_exec(f.driver, k_fail) == 0);
        ASSERT(cr_join(state, sizeof state, f.root, "state") == 0);
        cr_fill_pol(&pol, "src/**");
        cr_fill_job(&job, f.sha, "src/owned.c", "src/owned.c:1-3");
        cr_hex_fill(me, 64, 'b');
        lim_open(&lim);
        fill_cfg(&cfg, &f, state, me, &pol, &lim);
        fill_cand(&cand, &job, pol.pinned_maintainers[0]);
        ASSERT(zcl_contrib_autopilot_tick(&cfg, &cand, 1, &got) ==
               ZCL_AP_TICK_EXEC_FAILED);
        ASSERT(got.attempts_used == 1);
        ASSERT(!got.preflight_repaired);
        ASSERT(got.final_state == ZCL_CFSM_COOLDOWN);
        ASSERT_STR_EQ(got.reason, "driver_exit");
        ASSERT(got.bundle_path[0] == '\0');
        ASSERT(state_has(state, "status.json", "\"consecutive_local_fails\":1,"));
        ASSERT(state_has(state, "telemetry.jsonl", "\"outcome\":\"local_fail\""));
        ASSERT(cr_tree_ok(&f));
    } TEST_END
    cr_drop(&f);
    return failures;
}
#endif

int contrib_autopilot_e2e(void)
{
#if !defined(_WIN32)
    return t_submit() + t_fail();
#else
    return 0;
#endif
}

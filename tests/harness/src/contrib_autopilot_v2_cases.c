/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: host-guard yield and offload downgrade for one autopilot tick. */
#include "command/native_contrib_autopilot.h"
#include "command/native_contrib_host_guard.h"
#include "command/native_contrib_init.h"
#include "test/test_core.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <dirent.h>
#else
#include <direct.h>
#endif

enum { V2_PATH = 4096 };

struct v2_fix {
    char root[V2_PATH];
    char state[V2_PATH];
    char scratch[V2_PATH];
    char driver[V2_PATH];
    char marker[V2_PATH];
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

static void hex_fill(char *d, int n, char c)
{
    memset(d, c, (size_t)n);
    d[n] = '\0';
}

static int write_exec(const char *path, const char *body)
{
    char resolved[V2_PATH];
    bool occupied = false;
    if (!zcl_contrib_init_write(path, body, strlen(body), true, &occupied,
                                resolved, sizeof resolved))
        return -1;
    return chmod(path, 0755) == 0 ? 0 : -1;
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
    snprintf(p->handle, sizeof p->handle, "slicev2");
}

static int fix_open(struct v2_fix *f, const char *tag)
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
    memset(&f->lim, 0, sizeof f->lim);
    f->lim.max_jobs_per_day = 100;
    f->lim.max_tokens_per_day = 1000000;
    f->lim.max_driver_minutes_per_day = 1000;
    f->lim.max_submissions_per_hour = 100;
    f->lim.circuit_breaker_fails = 5;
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

static void fix_drop(struct v2_fix *f)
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

static int state_has(const struct v2_fix *f, const char *leaf, const char *needle)
{
    char path[V2_PATH];
    char buf[8192];
    size_t n = 0;
    if (!join2(path, sizeof path, f->state, leaf)) return 0;
    if (!zcl_contrib_init_read(path, buf, sizeof buf, &n, true)) return 0;
    return strstr(buf, needle) != NULL;
}

static void snap_unknown(struct zcl_contrib_host_snapshot *s)
{
    memset(s, 0, sizeof *s);
    s->local_minute_of_day = -1;
    s->on_battery = -1;
    s->host_load_pct = -1;
    s->ram_avail_mb = -1;
    s->disk_free_gb = -1;
}

static void fill_cand(struct zcl_contrib_autopilot_candidate *c,
                      const struct v2_fix *f, const char *id)
{
    struct zcl_contrib_job *j = &c->job;
    memset(c, 0, sizeof *c);
    snprintf(j->card_id, sizeof j->card_id, "%s", id);
    j->area = ZCL_CONTRIB_AREA_CLI_UX;
    j->difficulty = ZCL_CONTRIB_DIFF_S;
    memset(j->base_commit, 'b', 40);
    snprintf(j->owned_paths[0], sizeof j->owned_paths[0], "src/owned.c");
    j->owned_path_count = 1;
    snprintf(j->test_group, sizeof j->test_group, "autopilot");
    j->offload_ok = true;
    j->lease_ttl_s = 3600;
    j->max_attempts = 2;
    j->est_tokens = 40;
    snprintf(j->summary, sizeof j->summary, "slice v2");
    snprintf(j->focus_ranges[0], sizeof j->focus_ranges[0], "src/owned.c:1-3");
    j->focus_count = 1;
    j->expires_at = 2000000000LL;
    hex_fill(c->need_post_id, 64, 'd');
    memcpy(c->maintainer_pubkey, f->pin, 65);
    c->need_created_at = f->cfg.now_unix - 30;
}

static int quiet_ok(const struct v2_fix *f, const struct zcl_contrib_autopilot_result *got)
{
    if (got->outcome != ZCL_AP_TICK_YIELDED) return 0;
    if (strcmp(got->reason, "quiet_hours") != 0) return 0;
    if (got->driver_used[0] != '\0') return 0;
    if (!missing(f->marker)) return 0;
    if (!scratch_clean(f->scratch)) return 0;
    if (!state_has(f, "telemetry.jsonl", "\"outcome\":\"yielded\"")) return 0;
    return state_has(f, "telemetry.jsonl", "\"tokens_used\":0");
}

static int t_quiet(void)
{
    struct v2_fix f;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_autopilot_result got;
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("quiet hours yield before any driver or worktree") {
        ASSERT(fix_open(&f, "ap_quiet") == 0);
        snprintf(f.pol.quiet_hours_local, sizeof f.pol.quiet_hours_local,
                 "09:00-17:30");
        snap_unknown(&snap);
        snap.local_minute_of_day = 10 * 60;
        f.cfg.host_snapshot = &snap;
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, NULL, 0, &got) ==
               ZCL_AP_TICK_YIELDED);
        ASSERT(quiet_ok(&f, &got));
    } TEST_END
    fix_drop(&f);
    return failures;
}

static int t_battery(void)
{
    struct v2_fix f;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_autopilot_result got;
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("battery yield spends nothing when charging is required") {
        ASSERT(fix_open(&f, "ap_batt") == 0);
        f.pol.allow_on_battery = false;
        snap_unknown(&snap);
        snap.on_battery = 1;
        f.cfg.host_snapshot = &snap;
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, NULL, 0, &got) ==
               ZCL_AP_TICK_YIELDED);
        ASSERT_STR_EQ(got.reason, "on_battery");
        ASSERT(got.driver_used[0] == '\0');
        ASSERT(missing(f.marker));
        ASSERT(scratch_clean(f.scratch));
        ASSERT(state_has(&f, "telemetry.jsonl", "\"tokens_used\":0"));
    } TEST_END
    fix_drop(&f);
    return failures;
}

static int t_offload(void)
{
    struct v2_fix f;
    struct zcl_contrib_host_snapshot snap;
    struct zcl_contrib_autopilot_candidate cand;
    struct zcl_contrib_autopilot_result got;
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("low RAM keeps the tick and records patch-only offload") {
        ASSERT(fix_open(&f, "ap_ram") == 0);
        f.cfg.dry_run = true;
        f.pol.allow_on_battery = true;
        f.pol.execution_mode = ZCL_CONTRIB_EXEC_FULL_LOCAL;
        snap_unknown(&snap);
        snap.on_battery = 0;
        snap.ram_avail_mb = 512;
        snap.disk_free_gb = 20;
        f.cfg.host_snapshot = &snap;
        fill_cand(&cand, &f, "card-ram");
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, &cand, 1, &got) ==
               ZCL_AP_TICK_SUBMITTED);
        ASSERT_STR_EQ(got.reason, "dry_run");
        ASSERT_STR_EQ(got.driver_used, "grok");
        ASSERT(state_has(&f, "status.json",
                         "\"compute_mode\":\"PATCH_ONLY_OFFLOAD\""));
        ASSERT(missing(f.marker));
        ASSERT(scratch_clean(f.scratch));
    } TEST_END
    fix_drop(&f);
    return failures;
}

static int t_disarmed(void)
{
    struct v2_fix f;
    struct zcl_contrib_autopilot_candidate cand;
    struct zcl_contrib_autopilot_result got;
    int failures = 0;
    memset(&f, 0, sizeof f);
    TEST_CASE("a disarmed guard ignores quiet hours and the default load cap") {
        ASSERT(fix_open(&f, "ap_off") == 0);
        f.cfg.dry_run = true;
        f.cfg.use_host_guard = false;
        f.cfg.host_snapshot = NULL;
        snprintf(f.pol.quiet_hours_local, sizeof f.pol.quiet_hours_local,
                 "09:00-17:30");
        f.pol.allow_on_battery = false;
        f.pol.max_host_load_pct = 70;
        fill_cand(&cand, &f, "card-off");
        ASSERT(zcl_contrib_autopilot_tick(&f.cfg, &cand, 1, &got) ==
               ZCL_AP_TICK_SUBMITTED);
        ASSERT_STR_EQ(got.reason, "dry_run");
        ASSERT(missing(f.marker));
    } TEST_END
    fix_drop(&f);
    return failures;
}

int contrib_autopilot_v2_cases(void)
{
    return t_quiet() + t_battery() + t_offload() + t_disarmed();
}

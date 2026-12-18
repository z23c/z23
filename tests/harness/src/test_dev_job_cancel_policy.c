/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Acceptance tests for the PCN receiver compute policy gate
 * (tools/command/native_host_compute_policy.c, ops.host.policy) and real
 * process-group job cancellation (tools/command/native_dev_job_cancel.c,
 * dev.loop.job.cancel, dev.fleet.job operation=cancel), against an isolated
 * state root, a throwaway git repository and real forked sessions. */

#include "test/test_core.h"

#include "command/native_command.h"
#include "command/native_dev_job.h"
#include "command/native_host_compute_policy.h"
#include "devloop.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "util/spawn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
int test_dev_job_cancel_policy(void)
{
    printf("test_dev_job_cancel_policy: skipped on Windows\n");
    return 0;
}
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>

static char g_base[512], g_repo[1024], g_policy[600];
static char g_saved_state[1024];
static bool g_had_state;
static pid_t g_outer; /* the job-child stand-in forked by the launch hook */
static struct zcl_dev_job_hooks g_hooks;

struct dc_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static void dc_begin(struct dc_call *c)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    c->request.input = &c->input;
    zcl_command_reply_init(&c->reply, "zcl.dev_job.v1");
}

static void dc_end(struct dc_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static bool dc_ok(const struct dc_call *c)
{
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

static const char *dc_str(const struct dc_call *c, const char *k)
{
    const char *s = json_get_str(json_get(&c->reply.data, k));
    return s ? s : "";
}
static int64_t dc_int(const struct dc_call *c, const char *k)
{
    return json_get_int(json_get(&c->reply.data, k));
}
static bool dc_bool(const struct dc_call *c, const char *k)
{
    return json_get_bool(json_get(&c->reply.data, k));
}

static bool dc_error_is(const struct dc_call *c, const char *code)
{
    return c->reply.status != ZCL_COMMAND_STATUS_PASSED &&
           !strcmp(c->reply.error.code, code);
}

/* --- fixture: isolated state root, git repo, real job sessions --- */

static void dc_git(const char *a, const char *b, const char *c,
                   const char *d, const char *e)
{
    const char *argv[] = {"git", "-c", "user.name=t", "-c",
                          "user.email=t@example.invalid", "-c",
                          "commit.gpgsign=false", a, b, c, d, e, NULL};
    char out[512];
    if (zcl_spawn_capture_in_dir_observed(argv, g_repo, out, sizeof(out),
                                           20000, NULL) != 0)
        abort();
}

/* The launch-hook stand-in for the detached exec child: fork a new
 * session (the production tree shape), an inner sleep under it, record
 * the leader's pid in the job's pid pointer, then hold. */
static bool dc_launch(const char *id)
{
    char dir[ZCL_DEV_JOB_PATH_MAX], path[ZCL_DEV_JOB_PATH_MAX + 8], ready = 0;
    int sync_fd[2];
    FILE *f;
    if (pipe(sync_fd) != 0)
        return false;
    g_outer = fork();
    if (g_outer == 0) {
        (void)close(sync_fd[0]);
        setsid();
        pid_t inner = fork();
        if (inner == 0) {
            (void)close(sync_fd[1]);
            execl("/bin/sh", "sh", "-c", "sleep 60", (char *)NULL);
            _exit(127);
        }
        if (write(sync_fd[1], "R", 1) != 1)
            _exit(126);
        (void)close(sync_fd[1]);
        for (;;) (void)pause();
    }
    (void)close(sync_fd[1]);
    bool synced = g_outer > 0 && read(sync_fd[0], &ready, 1) == 1 && ready == 'R';
    (void)close(sync_fd[0]);
    if (!synced || !zcl_dev_job_dir(id, dir, sizeof(dir)))
        return false;
    (void)snprintf(path, sizeof(path), "%s/pid", dir);
    if (!(f = fopen(path, "w")))
        return false;
    (void)fprintf(f, "%ld\n", (long)g_outer);
    (void)fclose(f);
    return true;
}

static void dc_setup(void)
{
    char state[1024];
    const char *old = getenv("XDG_STATE_HOME");
    g_hooks.launch = dc_launch;
    g_hooks.primary_checkout = NULL;
    g_had_state = old != NULL;
    if (old) (void)snprintf(g_saved_state, sizeof(g_saved_state), "%s", old);
    test_make_tmpdir(g_base, sizeof(g_base), "dc_cancel_policy", "rig");
    (void)snprintf(state, sizeof(state), "%s/state", g_base);
    (void)snprintf(g_repo, sizeof(g_repo), "%s/repo", g_base);
    (void)snprintf(g_policy, sizeof(g_policy), "%s/host-compute-policy.json", g_base);
    if (mkdir(state, 0700) != 0 || mkdir(g_repo, 0700) != 0 ||
        setenv("XDG_STATE_HOME", state, 1) != 0)
        abort();
    dc_git("init", "-q", NULL, NULL, NULL);
    dc_git("commit", "-q", "--allow-empty", "-m", "fixture");
    g_hooks.primary_checkout = g_repo;
    zcl_dev_job_set_hooks(&g_hooks);
    zcl_host_compute_policy_set_test_path(g_policy);
    (void)remove(g_policy);
}

static void dc_restore(void)
{
    zcl_host_compute_policy_set_test_path(NULL);
    zcl_dev_job_set_hooks(NULL);
    if (g_had_state) (void)setenv("XDG_STATE_HOME", g_saved_state, 1);
    else (void)unsetenv("XDG_STATE_HOME");
}

/* Start one real local job through dev.loop.job.start (argv[0] z23-dev is
 * allowlisted; the launch hook forks the session). Fills id and log. */
static bool dc_start_job(struct dc_call *c, char *id, size_t id_cap,
                         char *log, size_t log_cap)
{
    struct json_value arr = {0}, s = {0};
    dc_begin(c);
    (void)json_push_kv_str(&c->input, "cwd", g_repo);
    json_set_array(&arr);
    json_set_str(&s, "z23-dev");
    (void)json_push_back(&arr, &s);
    (void)json_push_kv(&c->input, "argv", &arr);
    json_free(&s);
    json_free(&arr);
    zcl_native_handle_dev_job_start(&c->request, &c->reply);
    if (!dc_ok(c))
        return false;
    (void)snprintf(id, id_cap, "%s", dc_str(c, "job_id"));
    (void)snprintf(log, log_cap, "%s", dc_str(c, "log"));
    return id[0] && log[0] && g_outer > 0;
}

/* One pure admission probe: true only when the policy refuses. */
#define DC_REFUSE(p, snap, task) \
    (!zcl_host_compute_admit(p, snap, task, code, sizeof(code), msg, sizeof(msg)))

static int dc_policy_persist_and_admit(void){
    int failures = 0;
    struct zcl_host_compute_policy pol, back;
    struct zcl_host_compute_snapshot snap = {
        .running_jobs = 0,
        .local_minute_of_day = -1,
        .on_battery = false,
        .host_load_pct = -1,
        .ram_avail_mb = -1,
        .disk_free_gb = 50,
    };
    char code[64], msg[192];
    struct stat st;
    bool exists = true;
    TEST("host compute policy: round-trip, defaults, typed refusals") {
        zcl_host_compute_policy_default(&pol);
        pol.paused = true;
        pol.max_concurrent_jobs = 5;
        pol.min_ram_mib = 4096;
        (void)snprintf(pol.quiet_hours, sizeof(pol.quiet_hours), "23:00-06:30");
        (void)snprintf(pol.allowed_tasks, sizeof(pol.allowed_tasks), "build,test");
        ASSERT(zcl_host_compute_policy_save(&pol));
        ASSERT(stat(g_policy, &st) == 0 && (st.st_mode & 0777) == 0600);
        ASSERT(zcl_host_compute_policy_load(&back, &exists) && exists);
        ASSERT(back.paused && back.max_concurrent_jobs == 5 &&
               back.max_load_pct == 85 && back.min_ram_mib == 4096);
        ASSERT_STR_EQ(back.quiet_hours, "23:00-06:30");
        ASSERT_STR_EQ(back.allowed_tasks, "build,test");
        ASSERT(remove(g_policy) == 0);
        exists = true;
        ASSERT(zcl_host_compute_policy_load(&back, &exists) && !exists);
        ASSERT(!back.paused && back.max_concurrent_jobs == 2 &&
               back.min_ram_mib == 1024 && back.max_load_pct == 85);
        zcl_host_compute_policy_default(&pol);
        pol.paused = true;
        ASSERT(DC_REFUSE(&pol, &snap, "test"));
        ASSERT_STR_EQ(code, ZCL_HOST_POLICY_PAUSED_CODE);
        pol.paused = false;
        (void)snprintf(pol.allowed_tasks, sizeof(pol.allowed_tasks), "build");
        ASSERT(DC_REFUSE(&pol, &snap, "test"));
        ASSERT_STR_EQ(code, ZCL_HOST_POLICY_TASK_DENIED_CODE);
        zcl_host_compute_policy_default(&pol);
        snap.running_jobs = 2;
        ASSERT(DC_REFUSE(&pol, &snap, "test"));
        ASSERT_STR_EQ(code, ZCL_HOST_POLICY_AT_CAPACITY_CODE);
        pol.max_concurrent_jobs = 0; /* 0 denies every remote job */
        snap.running_jobs = 0;
        ASSERT(DC_REFUSE(&pol, &snap, "test"));
        ASSERT_STR_EQ(code, ZCL_HOST_POLICY_AT_CAPACITY_CODE);
        zcl_host_compute_policy_default(&pol);
        (void)snprintf(pol.quiet_hours, sizeof(pol.quiet_hours), "00:00-23:59");
        snap.local_minute_of_day = 100; /* inside the quiet window */
        ASSERT(DC_REFUSE(&pol, &snap, "test"));
        ASSERT_STR_EQ(code, ZCL_HOST_POLICY_GUARD_YIELD_CODE);
        pol.quiet_hours[0] = '\0';
        snap.host_load_pct = 950; /* 95% over the 85% ceiling */
        ASSERT(DC_REFUSE(&pol, &snap, "test"));
        ASSERT_STR_EQ(code, ZCL_HOST_POLICY_GUARD_YIELD_CODE);
        snap.host_load_pct = -1;
        snap.ram_avail_mb = 512; /* under the default 1024 MiB floor */
        ASSERT(DC_REFUSE(&pol, &snap, "test"));
        ASSERT_STR_EQ(code, ZCL_HOST_POLICY_GUARD_YIELD_CODE);
        snap.ram_avail_mb = -1;
        code[0] = '\0';
        ASSERT(zcl_host_compute_admit(&pol, &snap, "test", code, sizeof(code),
                                      msg, sizeof(msg)) && code[0] == '\0');
        PASS();
    } _test_next:;
    return failures;
}

static int dc_policy_handler(void)
{
    int failures = 0;
    struct dc_call c;
    struct zcl_host_compute_policy pol;
    bool exists = false;
    TEST("ops.host.policy: show, set, pause, resume") {
        dc_begin(&c);
        (void)json_push_kv_str(&c.input, "action", "show");
        zcl_native_handle_ops_host_policy(&c.request, &c.reply);
        ASSERT(dc_ok(&c) && !dc_bool(&c, "paused") &&
               !dc_bool(&c, "policy_file_exists") &&
               dc_int(&c, "max_concurrent_jobs") == 2);
        dc_end(&c);
        dc_begin(&c);
        (void)json_push_kv_str(&c.input, "action", "set");
        (void)json_push_kv_int(&c.input, "max_concurrent_jobs", 3); (void)json_push_kv_int(&c.input, "max_load_pct", 70);
        (void)json_push_kv_str(&c.input, "quiet_hours", "23:00-06:30"); (void)json_push_kv_str(&c.input, "allowed_tasks", "build,lint");
        zcl_native_handle_ops_host_policy(&c.request, &c.reply);
        ASSERT(dc_ok(&c) && dc_bool(&c, "policy_file_exists") &&
               dc_int(&c, "max_concurrent_jobs") == 3 &&
               dc_int(&c, "max_load_pct") == 70);
        ASSERT_STR_EQ(dc_str(&c, "quiet_hours"), "23:00-06:30");
        dc_end(&c);
        ASSERT(zcl_host_compute_policy_load(&pol, &exists) && exists &&
               pol.max_concurrent_jobs == 3);
        dc_begin(&c);
        (void)json_push_kv_str(&c.input, "action", "pause");
        zcl_native_handle_ops_host_policy(&c.request, &c.reply);
        ASSERT(dc_ok(&c) && dc_bool(&c, "paused"));
        dc_end(&c);
        dc_begin(&c);
        (void)json_push_kv_str(&c.input, "action", "resume");
        zcl_native_handle_ops_host_policy(&c.request, &c.reply);
        ASSERT(dc_ok(&c) && !dc_bool(&c, "paused"));
        dc_end(&c);
        dc_begin(&c);
        (void)json_push_kv_str(&c.input, "action", "bogus");
        zcl_native_handle_ops_host_policy(&c.request, &c.reply);
        ASSERT(dc_error_is(&c, "INVALID_INPUT"));
        dc_end(&c);
        (void)remove(g_policy);
        PASS();
    } _test_next:;
    return failures;
}

static int dc_cancel_real_session(void)
{
    int failures = 0;
    struct dc_call c, w;
    char id[64], log[ZCL_DEV_JOB_PATH_MAX];
    pid_t sid;
    int st = 0;
    TEST("dev.loop.job.cancel: kills the job process group, wait sees it") {
        ASSERT(dc_start_job(&c, id, sizeof(id), log, sizeof(log)));
        sid = getsid(g_outer);
        ASSERT(sid > 0 && sid != getsid(0) && sid != getpgrp());
        dc_begin(&w);
        (void)json_push_kv_str(&w.input, "job_id", id); (void)json_push_kv_int(&w.input, "timeout_s", 1);
        zcl_native_handle_dev_job_wait(&w.request, &w.reply);
        ASSERT_STR_EQ(dc_str(&w, "state"), "running");
        dc_end(&w);
        dc_begin(&w);
        (void)json_push_kv_str(&w.input, "job_id", id);
        zcl_native_handle_dev_loop_job_cancel(&w.request, &w.reply);
        ASSERT(dc_ok(&w) && dc_bool(&w, "cancelled") &&
               !dc_bool(&w, "already_finished") && dc_int(&w, "rc") == -15);
        ASSERT_STR_EQ(dc_str(&w, "state"), "cancelled");
        ASSERT_STR_EQ(dc_str(&w, "log"), log);
        dc_end(&w);
        ASSERT(waitpid(g_outer, &st, 0) == g_outer && WIFSIGNALED(st));
        /* the whole session (the inner sleep included) is gone: the
         * production sweep predicate, zombies not counted */
        ASSERT(zcl_devloop_process_session_members((int64_t)sid, 0) == 0);
        dc_begin(&w);
        (void)json_push_kv_str(&w.input, "job_id", id); (void)json_push_kv_int(&w.input, "timeout_s", 1);
        zcl_native_handle_dev_job_wait(&w.request, &w.reply);
        ASSERT_STR_EQ(dc_str(&w, "state"), "failed");
        ASSERT_EQ(dc_int(&w, "rc"), -15);
        dc_end(&w);
        dc_end(&c);
        /* a job that already finished cancels cleanly */
        ASSERT(dc_start_job(&c, id, sizeof(id), log, sizeof(log)));
        FILE *f = fopen(log, "w");
        ASSERT(f && fputs("job done\nrc=0\n", f) >= 0 && fclose(f) == 0);
        ASSERT(kill(g_outer, SIGKILL) == 0);
        ASSERT(waitpid(g_outer, NULL, 0) == g_outer);
        dc_begin(&w);
        (void)json_push_kv_str(&w.input, "job_id", id);
        zcl_native_handle_dev_loop_job_cancel(&w.request, &w.reply);
        ASSERT(dc_ok(&w) && !dc_bool(&w, "cancelled") &&
               dc_bool(&w, "already_finished") && dc_int(&w, "rc") == 0);
        ASSERT_STR_EQ(dc_str(&w, "log"), log);
        dc_end(&w);
        dc_end(&c);
        PASS();
    } _test_next:;
    return failures;
}

static int dc_fleet_gate_and_cancel(void)
{
    int failures = 0;
    struct dc_call c, w;
    struct zcl_host_compute_policy pol;
    char id[64], log[ZCL_DEV_JOB_PATH_MAX], head[128] = {0};
    const char *rev[] = {"git", "rev-parse", "HEAD", NULL};
    TEST("dev.fleet.job: policy gate refuses, cancel dispatches locally") {
        ASSERT(zcl_spawn_capture_in_dir_observed(rev, g_repo, head,
                                                 sizeof(head), 15000, NULL) == 0);
        head[strcspn(head, "\r\n")] = 0;
        zcl_host_compute_policy_default(&pol);
        pol.paused = true;
        ASSERT(zcl_host_compute_policy_save(&pol));
        dc_begin(&c);
        (void)json_push_kv_str(&c.input, "operation", "start"); (void)json_push_kv_str(&c.input, "cwd", g_repo);
        (void)json_push_kv_str(&c.input, "expected_head", head); (void)json_push_kv_str(&c.input, "task", "lint");
        zcl_native_handle_dev_fleet_job(&c.request, &c.reply);
        ASSERT(dc_error_is(&c, ZCL_HOST_POLICY_PAUSED_CODE));
        dc_end(&c);
        ASSERT(remove(g_policy) == 0);
        ASSERT(dc_start_job(&c, id, sizeof(id), log, sizeof(log)));
        pol.paused = false;
        pol.max_concurrent_jobs = 1; /* one live job: at capacity */
        ASSERT(zcl_host_compute_policy_save(&pol));
        dc_begin(&w);
        (void)json_push_kv_str(&w.input, "operation", "start"); (void)json_push_kv_str(&w.input, "cwd", g_repo);
        (void)json_push_kv_str(&w.input, "expected_head", head); (void)json_push_kv_str(&w.input, "task", "test");
        (void)json_push_kv_str(&w.input, "group", "dev_job");
        zcl_native_handle_dev_fleet_job(&w.request, &w.reply);
        ASSERT(dc_error_is(&w, ZCL_HOST_POLICY_AT_CAPACITY_CODE));
        dc_end(&w);
        ASSERT(remove(g_policy) == 0);
        dc_begin(&w);
        (void)json_push_kv_str(&w.input, "operation", "cancel"); (void)json_push_kv_str(&w.input, "job_id", id);
        zcl_native_handle_dev_fleet_job(&w.request, &w.reply);
        ASSERT(dc_ok(&w) && dc_bool(&w, "cancelled") && dc_int(&w, "rc") == -15);
        ASSERT(waitpid(g_outer, NULL, 0) == g_outer);
        dc_end(&w);
        dc_end(&c);
        PASS();
    } _test_next:;
    return failures;
}

static bool dc_exec_launch_double_fork(const char *id)
{
    pid_t mid = fork();
    if (mid < 0)
        return false;
    if (mid == 0) {
        (void)setsid();
        pid_t gc = fork();
        if (gc == 0) {
            struct zcl_dev_job_hooks dh = {
                .primary_checkout = g_repo,
                .runner_direct = true,
            };
            zcl_dev_job_set_hooks(&dh);
            struct dc_call ex;
            dc_begin(&ex);
            (void)json_push_kv_str(&ex.input, "job_id", id);
            zcl_native_handle_dev_job_exec(&ex.request, &ex.reply);
            _exit(0);
        }
        _exit(0);
    }
    (void)waitpid(mid, NULL, 0);
    return true;
}

static int dc_exec_setsid_cancel(void)
{
    int failures = 0;
    struct dc_call c, w;
    struct zcl_dev_job_hooks h = {
        .primary_checkout = g_repo,
        .launch = dc_exec_launch_double_fork,
    };
    struct json_value arr = {0}, s = {0};
    TEST("dev.loop.job.exec: grandchild establishes sid==pid so cancel kills it") {
        zcl_dev_job_set_hooks(&h);
        dc_begin(&c);
        (void)json_push_kv_str(&c.input, "cwd", g_repo);
        (void)json_push_kv_bool(&c.input, "dedupe", false);
        json_set_array(&arr);
        json_set_str(&s, "make"); (void)json_push_back(&arr, &s);
        json_set_str(&s, "--eval=all:;@sleep 30"); (void)json_push_back(&arr, &s);
        json_set_str(&s, "all"); (void)json_push_back(&arr, &s);
        json_free(&s);
        (void)json_push_kv(&c.input, "argv", &arr);
        json_free(&arr);
        zcl_native_handle_dev_job_start(&c.request, &c.reply);
        ASSERT(dc_ok(&c));
        const char *id = dc_str(&c, "job_id");
        long pid = dc_int(&c, "pid");
        ASSERT(id[0] && pid > 1);
        ASSERT_EQ((long)getsid((pid_t)pid), pid);
        dc_begin(&w);
        (void)json_push_kv_str(&w.input, "job_id", id);
        zcl_native_handle_dev_loop_job_cancel(&w.request, &w.reply);
        ASSERT(dc_ok(&w) && dc_bool(&w, "cancelled") && dc_int(&w, "rc") == -15);
        dc_end(&w);
        ASSERT(zcl_devloop_process_session_members((int64_t)pid, 0) == 0);
        ASSERT(kill((pid_t)pid, 0) != 0 && errno == ESRCH);
        dc_end(&c);
        zcl_dev_job_set_hooks(&g_hooks);
        PASS();
    } _test_next:;
    zcl_dev_job_set_hooks(&g_hooks);
    return failures;
}

int test_dev_job_cancel_policy(void)
{
    int failures = 0;
    dc_setup();
    failures += dc_policy_persist_and_admit();
    failures += dc_policy_handler();
    failures += dc_cancel_real_session();
    failures += dc_fleet_gate_and_cancel();
    failures += dc_exec_setsid_cancel();
    dc_restore();
    printf("dev_job_cancel_policy: %s\n", failures ? "FAIL" : "PASS");
    return failures;
}
#endif

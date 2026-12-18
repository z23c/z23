/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Weight file loader and dev.fleet.job execution driver for
 *          dev.fleet.fanout. Reuses dev.fleet.job for every remote and local
 *          slice; adds no new scheduler or remote execution protocol. */

#include "native_dev_fleet_fanout_internal.h"

#include "command/native_command.h"
#include "config/command_catalog.h"
#include "dev/test_group_weights.h"
#include "json/json.h"
#include "platform/clock.h"
#include "util/spawn.h"

#include <stdio.h>
#include <string.h>

#define FANOUT_WEIGHTS_BUF_MAX (256u * 1024u)
#define FANOUT_WEIGHTS_MAX_ROWS 1024u

void zcl_fleet_fanout_load_weights(struct zcl_command_reply *reply,
                                   const char *root,
                                   struct fleet_fanout_task *tasks,
                                   size_t task_count)
{
    if (!reply || !tasks || task_count == 0)
        return;
    char path[2048];
    const char *base = (root && root[0]) ? root : ".";
    int n = snprintf(path, sizeof(path), "%s/%s", base,
                     ZCL_TEST_GROUP_WEIGHTS_PATH);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return;
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return;
    char *buf = zcl_reply_alloc(reply, FANOUT_WEIGHTS_BUF_MAX + 1u,
                                "fanout_weights_buf");
    struct fleet_fanout_weight_entry *rows = zcl_reply_alloc(
        reply, FANOUT_WEIGHTS_MAX_ROWS * sizeof(*rows), "fanout_weights_rows");
    if (buf && rows) {
        size_t got = fread(buf, 1, FANOUT_WEIGHTS_BUF_MAX, fp);
        buf[got] = '\0';
        size_t count = fleet_fanout_parse_weights_buf(
            buf, got, rows, FANOUT_WEIGHTS_MAX_ROWS);
        (void)fleet_fanout_apply_weights(tasks, task_count, rows, count, false);
    }
    (void)fclose(fp);
}

static bool fanout_resolve_head(const char *cwd, const char *given,
                                char out[65])
{
    if (given && given[0]) {
        (void)snprintf(out, 65, "%s", given);
        return true;
    }
    const char *argv[] = {"git", "rev-parse", "HEAD", NULL};
    char buf[128] = {0};
    if (zcl_spawn_capture_in_dir_observed(argv, cwd, buf, sizeof(buf),
                                          15000, NULL) != 0)
        return false;
    buf[strcspn(buf, "\r\n")] = '\0';
    if (strlen(buf) != 40)
        return false;
    (void)snprintf(out, 65, "%s", buf);
    return true;
}

static const char *fanout_job_task_name(const char *kind, const char *task_name)
{
    if (strcmp(kind, "test") == 0)
        return "test";
    if (strcmp(kind, "build") == 0) {
        if (strcmp(task_name, "build") == 0 ||
            strcmp(task_name, "dev-bin") == 0 ||
            strcmp(task_name, "lint") == 0 ||
            strcmp(task_name, "lint-fast-preflight") == 0)
            return task_name;
        return "build";
    }
    return NULL;
}

static void fanout_invoke_job(const struct zcl_command_request *parent,
                              const struct json_value *input,
                              struct zcl_command_reply *reply)
{
    struct zcl_command_request sub = *parent;
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(zcl_command_catalog(), "dev.fleet.job", NULL);
#if defined(ZCL_TESTING) && !defined(ZCL_DEV_BUILD)
    /* Test binaries carry the release catalog with unbound dev handlers.
     * Exercise the real job handler and registry validation with mock transport. */
    struct zcl_command_spec bound;
    if (spec) {
        bound = *spec;
        bound.handler = zcl_native_handle_dev_fleet_job;
        spec = &bound;
    }
#endif
    sub.input = input;
    sub.spec = spec;
    sub.invoked_name = "dev.fleet.job";
    zcl_command_reply_init(reply, "zcl.dev_job.v1");
    char why[256] = {0};
    if (!spec || !spec->handler ||
        !zcl_command_registry_input_validate(spec, input, why, sizeof(why))) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "JOB_INPUT_FAILED",
                               "validate", false, false,
                               why[0] ? why : "dev.fleet.job unavailable",
                               "dev.fleet.fanout");
        return;
    }
    spec->handler(&sub, reply);
}

static void fanout_record_reply_error(struct fleet_fanout_slice_result *res,
                                      const struct zcl_command_reply *reply,
                                      const char *fallback_code,
                                      const char *fallback_msg)
{
    res->ok = false;
    res->exit_code = reply && reply->exit_code != 0 ? (int)reply->exit_code : 1;
    (void)snprintf(res->state, sizeof(res->state), "%s", "failed");
    const char *code = (reply && reply->error.code[0]) ? reply->error.code
                                                       : fallback_code;
    const char *msg = (reply && reply->error.message[0]) ? reply->error.message
                                                         : fallback_msg;
    (void)snprintf(res->error_code, sizeof(res->error_code), "%s", code);
    (void)snprintf(res->error_message, sizeof(res->error_message), "%s", msg);
}

static bool fanout_push_remote_fields(struct json_value *in,
                                      const struct fleet_fanout_machine *m,
                                      const struct fleet_fanout_route *r,
                                      const struct fleet_fanout_exec_opts *opts)
{
    if (m->is_local)
        return true;
    const char *peer = r->host_alias[0] ? r->host_alias : m->id;
    const char *slot = r->peer_binary[0] ? r->peer_binary : opts->peer_binary;
    bool ok = json_push_kv_str(in, "peer", peer);
    if (ok && slot[0])
        ok = json_push_kv_str(in, "peer_binary", slot);
    if (ok && opts->transport[0])
        ok = json_push_kv_str(in, "transport", opts->transport);
    return ok;
}

static bool fanout_build_start_input(struct json_value *in,
                                     const struct fleet_fanout_machine *m,
                                     const struct fleet_fanout_route *r,
                                     const struct fleet_fanout_task *t,
                                     const struct fleet_fanout_exec_opts *opts,
                                     const char *cwd, const char *head,
                                     const char *job_task)
{
    json_init(in);
    json_set_object(in);
    bool ok = json_push_kv_str(in, "operation", "start") &&
              json_push_kv_str(in, "cwd", cwd) &&
              json_push_kv_str(in, "expected_head", head) &&
              json_push_kv_str(in, "task", job_task);
    if (ok && strcmp(job_task, "test") == 0)
        ok = json_push_kv_str(in, "group", t->name);
    return ok && fanout_push_remote_fields(in, m, r, opts);
}

static bool fanout_start_slice(const struct zcl_command_request *request,
                               const struct fleet_fanout_machine *m,
                               const struct fleet_fanout_route *r,
                               const struct fleet_fanout_task *t,
                               const struct fleet_fanout_exec_opts *opts,
                               const char *cwd, const char *head,
                               struct fleet_fanout_slice_result *res)
{
    const char *job_task = fanout_job_task_name(opts->kind, t->name);
    if (!job_task) {
        fanout_record_reply_error(res, NULL, "UNSUPPORTED_EXEC_KIND",
                                  "dev.fleet.job does not support this execution kind");
        return false;
    }
    struct json_value in;
    if (!fanout_build_start_input(&in, m, r, t, opts, cwd, head, job_task)) {
        json_free(&in);
        fanout_record_reply_error(res, NULL, "JOB_INPUT_FAILED",
                                  "could not build dev.fleet.job start input");
        return false;
    }
    struct zcl_command_reply reply;
    fanout_invoke_job(request, &in, &reply);
    json_free(&in);
    bool ok = reply.status == ZCL_COMMAND_STATUS_PASSED;
    if (ok) {
        const char *jid = json_get_str(json_get(&reply.data, "job_id"));
        const char *st = json_get_str(json_get(&reply.data, "state"));
        if (jid && jid[0]) {
            (void)snprintf(res->job_id, sizeof(res->job_id), "%s", jid);
            (void)snprintf(res->state, sizeof(res->state), "%s",
                           st && st[0] ? st : "started");
        } else {
            ok = false;
            fanout_record_reply_error(res, &reply, "MISSING_JOB_ID",
                                      "dev.fleet.job start returned no job_id");
        }
    } else {
        fanout_record_reply_error(res, &reply, "JOB_START_FAILED",
                                  "dev.fleet.job start failed");
    }
    zcl_command_reply_free(&reply);
    return ok;
}

static void fanout_wait_slice(const struct zcl_command_request *request,
                              const struct fleet_fanout_machine *m,
                              const struct fleet_fanout_route *r,
                              const struct fleet_fanout_exec_opts *opts,
                              int64_t started_ns,
                              struct fleet_fanout_slice_result *res)
{
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    bool built = json_push_kv_str(&in, "operation", "wait") &&
                 json_push_kv_str(&in, "job_id", res->job_id) &&
                 json_push_kv_int(&in, "timeout_s", 230) &&
                 fanout_push_remote_fields(&in, m, r, opts);
    if (!built) {
        json_free(&in);
        fanout_record_reply_error(res, NULL, "JOB_INPUT_FAILED",
                                  "could not build dev.fleet.job wait input");
        return;
    }
    struct zcl_command_reply reply;
    fanout_invoke_job(request, &in, &reply);
    json_free(&in);
    int64_t elapsed = (clock_now_monotonic_ns() - started_ns) / 1000000LL;
    res->wall_ms = elapsed >= 0 ? elapsed : 0;
    if (reply.status != ZCL_COMMAND_STATUS_PASSED) {
        fanout_record_reply_error(res, &reply, "JOB_WAIT_FAILED",
                                  "dev.fleet.job wait failed");
        zcl_command_reply_free(&reply);
        return;
    }
    const char *st = json_get_str(json_get(&reply.data, "state"));
    const struct json_value *rc = json_get(&reply.data, "exit_code");
    (void)snprintf(res->state, sizeof(res->state), "%s", st ? st : "unknown");
    res->exit_code = (rc && rc->type == JSON_INT) ? (int)json_get_int(rc) : 0;
    res->ok = st && strcmp(st, "passed") == 0 && res->exit_code == 0;
    if (!res->ok) {
        if (res->exit_code == 0)
            res->exit_code = 1;
        (void)snprintf(res->error_code, sizeof(res->error_code), "%s",
                       "SLICE_NONZERO_EXIT");
        (void)snprintf(res->error_message, sizeof(res->error_message),
                       "slice finished with state=%s exit_code=%d",
                       res->state, res->exit_code);
    }
    zcl_command_reply_free(&reply);
}

static void fanout_exec_start_remotes(
    const struct zcl_command_request *request,
    const struct fleet_fanout_machine *machines,
    const struct fleet_fanout_route *routes,
    const struct fleet_fanout_task *tasks,
    const struct fleet_fanout_plan *plan,
    const struct fleet_fanout_exec_opts *opts,
    const char *cwd, const char *head, bool have_head,
    int64_t *started_ns, bool *remote_pending,
    struct fleet_fanout_exec_report *report)
{
    for (size_t i = 0; i < plan->assignment_count; i++) {
        size_t tidx = plan->assignments[i].task_index;
        size_t midx = plan->assignments[i].machine_index;
        struct fleet_fanout_slice_result *res = &report->slices[i];
        res->task_index = tidx;
        res->machine_index = midx;
        if (!have_head) {
            fanout_record_reply_error(res, NULL, "HEAD_UNAVAILABLE",
                                      "could not resolve checkout HEAD commit");
            continue;
        }
        if (machines[midx].is_local)
            continue;
        started_ns[i] = clock_now_monotonic_ns();
        remote_pending[i] = fanout_start_slice(
            request, &machines[midx], &routes[midx], &tasks[tidx],
            opts, cwd, head, res);
    }
}

static void fanout_exec_run_locals(
    const struct zcl_command_request *request,
    const struct fleet_fanout_machine *machines,
    const struct fleet_fanout_route *routes,
    const struct fleet_fanout_task *tasks,
    const struct fleet_fanout_plan *plan,
    const struct fleet_fanout_exec_opts *opts,
    const char *cwd, const char *head, int64_t *started_ns,
    struct fleet_fanout_exec_report *report)
{
    for (size_t i = 0; i < plan->assignment_count; i++) {
        size_t tidx = plan->assignments[i].task_index;
        size_t midx = plan->assignments[i].machine_index;
        if (!machines[midx].is_local)
            continue;
        started_ns[i] = clock_now_monotonic_ns();
        if (fanout_start_slice(request, &machines[midx], &routes[midx],
                               &tasks[tidx], opts, cwd, head,
                               &report->slices[i])) {
            fanout_wait_slice(request, &machines[midx], &routes[midx],
                              opts, started_ns[i], &report->slices[i]);
        }
    }
}

static void fanout_exec_wait_and_summarize(
    const struct zcl_command_request *request,
    const struct fleet_fanout_machine *machines,
    const struct fleet_fanout_route *routes,
    const struct fleet_fanout_plan *plan,
    const struct fleet_fanout_exec_opts *opts,
    int64_t t0_ns, const int64_t *started_ns, const bool *remote_pending,
    struct fleet_fanout_exec_report *report)
{
    for (size_t i = 0; i < plan->assignment_count; i++) {
        if (!remote_pending[i])
            continue;
        size_t midx = plan->assignments[i].machine_index;
        fanout_wait_slice(request, &machines[midx], &routes[midx],
                          opts, started_ns[i], &report->slices[i]);
    }
    int64_t total_ms = (clock_now_monotonic_ns() - t0_ns) / 1000000LL;
    report->actual_makespan_ms = total_ms >= 0 ? total_ms : 0;
    for (size_t i = 0; i < report->slice_count; i++) {
        if (!report->slices[i].ok) {
            if (report->all_ok)
                report->first_failed_idx = i;
            report->all_ok = false;
        }
    }
}

bool zcl_fleet_fanout_execute(const struct zcl_command_request *request,
                              const struct fleet_fanout_machine *machines,
                              const struct fleet_fanout_route *routes,
                              const struct fleet_fanout_task *tasks,
                              const struct fleet_fanout_plan *plan,
                              const struct fleet_fanout_exec_opts *opts,
                              struct fleet_fanout_exec_report *report)
{
    if (!request || !machines || !routes || !tasks || !plan || !opts || !report)
        return false;
    memset(report, 0, sizeof(*report));
    report->slice_count = plan->assignment_count;
    report->all_ok = true;

    const char *cwd = opts->cwd[0] ? opts->cwd : zcl_native_source_root(request);
    char head[65] = {0};
    bool have_head = fanout_resolve_head(cwd, opts->expected_head, head);

    int64_t t0_ns = clock_now_monotonic_ns();
    int64_t started_ns[FLEET_FANOUT_MAX_TASKS] = {0};
    bool remote_pending[FLEET_FANOUT_MAX_TASKS] = {0};

    fanout_exec_start_remotes(request, machines, routes, tasks, plan, opts,
                              cwd, head, have_head, started_ns, remote_pending,
                              report);
    if (have_head)
        fanout_exec_run_locals(request, machines, routes, tasks, plan, opts,
                               cwd, head, started_ns, report);
    fanout_exec_wait_and_summarize(request, machines, routes, plan, opts,
                                   t0_ns, started_ns, remote_pending, report);
    return true;
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * dev.loop.job.cancel: stop a job dev.loop.job.start launched. Reads the
 * job's handle and pid pointer, terminates the job's whole process
 * session (SIGTERM, bounded wait, SIGKILL tail; never the caller's own
 * session), then appends the terminal cancelled=true / rc=-15 marker that
 * dev.loop.job.wait reads, so a cancellation is observed at once. Also
 * owns the live running-job count behind the host compute policy
 * snapshot (native_host_compute_policy.h): the same pid-pointer state. */

#include "command/native_command.h"
#include "command/native_dev_job.h"
#include "command/native_host_compute_policy.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/os_proc.h"
#include "platform/time_compat.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32) && (defined(ZCL_DEV_BUILD) || defined(ZCL_TESTING))
#define JC_CAN_SIGNAL 1
#include "devloop.h"
#include <signal.h>
#include <sys/types.h>
#include <unistd.h>
#else
#define JC_CAN_SIGNAL 0
#endif

#if !defined(_WIN32)
#include <dirent.h>
#endif

#define JC_TERM_GRACE_MS 2000
#define JC_KILL_TAIL_MS 1000
#define JC_POLL_MS 25
#define JC_CANCEL_RC -15

/* running-job count: the host compute policy snapshot field. */

#if !defined(_WIN32)
static long jc_pid_of(const char *dir)
{
    char path[ZCL_DEV_JOB_PATH_MAX + 8], buf[32];
    FILE *f;
    size_t got;
    if (snprintf(path, sizeof(path), "%s/pid", dir) >= (int)sizeof(path) ||
        !(f = fopen(path, "r")))
        return 0;
    got = fread(buf, 1, sizeof(buf) - 1, f);
    (void)fclose(f);
    buf[got] = '\0';
    char *end = NULL;
    long v = strtol(buf, &end, 10);
    if (end == buf || v <= 1 || v > INT_MAX)
        return 0;
    return v;
}
#endif

int zcl_host_compute_running_jobs(void)
{
#if !defined(_WIN32)
    char root[ZCL_DEV_JOB_PATH_MAX];
    DIR *d = zcl_dev_job_root(root, sizeof(root), false) ? opendir(root)
                                                         : NULL;
    struct dirent *ent;
    int count = 0;
    if (!d)
        return errno == ENOENT ? 0 : -1;
    while (count <= 64 && (ent = readdir(d)) != NULL) {
        char dir[ZCL_DEV_JOB_PATH_MAX];
        long pid = 0;
        if (ent->d_name[0] != '.' &&
            snprintf(dir, sizeof(dir), "%s/%s", root, ent->d_name) <
                (int)sizeof(dir))
            pid = jc_pid_of(dir);
        if (pid > 0 && os_proc_pid_liveness((uint64_t)pid) !=
                           OS_PROC_LIVENESS_DEAD)
            count++;
    }
    closedir(d);
    return count;
#else
    return -1;
#endif
}

/* process-group termination: the whole job session, never the caller's. */

#if JC_CAN_SIGNAL
/* The job's session id, or -1 when no session can be named for it.
 * dev.loop.job.exec calls setsid(), so a live job's recorded pid is its
 * own session leader (sid == pid); refusing mismatches guards against
 * signaling an unrelated session if a stale pid is recycled. */
static pid_t jc_session_of(long pid)
{
    if (pid <= 1 || pid > INT_MAX)
        return -1;
    pid_t sid = getsid((pid_t)pid);
    return sid == (pid_t)pid ? sid : -1;
}

static bool jc_session_is_own(pid_t sid)
{
    return sid == getsid(0) || sid == getpgrp();
}

/* SIGTERM the whole session (the recorded child and every member that
 * moved to its own process group), wait the bounded grace, then the
 * SIGKILL tail that re-kills on every poll: the dev loop stop convention. */
static void jc_terminate(pid_t sid)
{
    static const int sigs[2] = {SIGTERM, SIGKILL};
    static const int budgets_ms[2] = {JC_TERM_GRACE_MS, JC_KILL_TAIL_MS};
    for (int step = 0; step < 2; step++) {
        (void)zcl_devloop_process_session_members((int64_t)sid, sigs[step]);
        int64_t deadline = platform_time_monotonic_ms() + budgets_ms[step];
        while (zcl_devloop_process_session_members((int64_t)sid, 0) > 0) {
            if (platform_time_monotonic_ms() >= deadline)
                break;
            platform_sleep_ms(JC_POLL_MS);
            if (step == 1)
                (void)zcl_devloop_process_session_members((int64_t)sid,
                                                           SIGKILL);
        }
    }
}
#endif

/* Append the terminal marker: cancelled=true, then rc=<n> as the log's
 * last complete line, exactly the shape dev.loop.job.wait reads. */
static bool jc_mark_cancelled(const char *log)
{
    FILE *f = fopen(log, "a");
    if (!f)
        return false;
    (void)fputs("cancelled=true\n", f);
    (void)fprintf(f, "rc=%d\n", JC_CANCEL_RC);
    return fclose(f) == 0;
}

/* the handler */

static void jc_fail(struct zcl_command_reply *reply, const char *code,
                    const char *msg, const char *evidence)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "normalize",
                           false, false, msg, evidence);
}

static void jc_reply(struct zcl_command_reply *reply, const char *id,
                     const char *log, bool cancelled, bool already, int rc,
                     long pid)
{
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "job_id", id);
    (void)json_push_kv_str(&reply->data, "state",
                           cancelled ? "cancelled" : "already_finished");
    (void)json_push_kv_bool(&reply->data, "cancelled", cancelled);
    (void)json_push_kv_bool(&reply->data, "already_finished", already);
    (void)json_push_kv_int(&reply->data, "rc", rc);
    (void)json_push_kv_int(&reply->data, "pid", pid);
    (void)json_push_kv_str(&reply->data, "log", log ? log : "");
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}

static bool jc_load_job(const struct zcl_command_request *request,
                        struct zcl_command_reply *reply, const char **id_out,
                        struct json_value *handle, const char **log_out)
{
    const struct json_value *in = request ? request->input : NULL;
    const char *id = zcl_dev_job_str(json_get(in, "job_id"));
    const char *source_root = zcl_dev_job_source_root(request);
    if (!id || !zcl_dev_job_id_valid(id)) {
        jc_fail(reply, "INVALID_INPUT",
                "job_id is required: the id dev loop job start returned",
                "input.job_id");
        return false;
    }
    if (!zcl_dev_job_read_handle(id, handle)) {
        jc_fail(reply, "JOB_UNKNOWN", "no readable handle for that job id",
                "input.job_id");
        return false;
    }
    const char *log = zcl_dev_job_str(json_get(handle, "log"));
    const char *cwd = zcl_dev_job_str(json_get(handle, "cwd"));
    if (!log || !cwd) {
        json_free(handle);
        jc_fail(reply, "JOB_UNKNOWN", "the job handle is unusable",
                "input.job_id");
        return false;
    }
    if (!zcl_dev_job_worktree_registered_scoped(cwd, source_root)) {
        json_free(handle);
        jc_fail(reply, "JOB_NOT_ALLOWED",
                "job belongs to a different checkout", "input.job_id");
        return false;
    }
    *id_out = id;
    *log_out = log;
    return true;
}

static bool jc_stop_pid(long pid, struct zcl_command_reply *reply)
{
    if (pid <= 0)
        return true;
#if JC_CAN_SIGNAL
    pid_t sid = jc_session_of(pid);
    if (sid >= 0 && jc_session_is_own(sid)) {
        jc_fail(reply, "CANCEL_UNSAFE",
                "the job's session is this process's own; refusing to "
                "signal it",
                "job.pid");
        return false;
    }
    if (sid >= 0)
        jc_terminate(sid);
    return true;
#else
    jc_fail(reply, "CANCEL_UNSUPPORTED",
            "terminating a live job needs the dev binary", "job.pid");
    return false;
#endif
}

void zcl_native_handle_dev_loop_job_cancel(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    struct json_value handle;
    const char *id = NULL, *log = NULL;
    int rc = 0;
    long pid = 0;
    if (!reply || !jc_load_job(request, reply, &id, &handle, &log))
        return;
    enum zcl_dev_job_state state = zcl_dev_job_eval(id, &handle, &rc, &pid);
    if (state == ZCL_DEV_JOB_PASSED || state == ZCL_DEV_JOB_FAILED) {
        jc_reply(reply, id, log, false, true, rc, pid);
        json_free(&handle);
        return;
    }
    if (!jc_stop_pid(pid, reply)) {
        json_free(&handle);
        return;
    }
    if (!jc_mark_cancelled(log)) {
        json_free(&handle);
        jc_fail(reply, "MARK_WRITE_FAILED",
                "the cancelled marker could not be appended to the job log",
                "job.log");
        return;
    }
    jc_reply(reply, id, log, true, false, JC_CANCEL_RC, pid);
    json_free(&handle);
}

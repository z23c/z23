/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The machine owner's admission policy for compute jobs this machine
 * runs for others (dev.fleet.job dispatch): persisted as one atomic 0600
 * JSON file under the platform state root, evaluated purely against one
 * bounded snapshot, answered with typed refusal codes. The quiet-hours,
 * battery, host-load and RAM/disk floor math is NOT duplicated here:
 * zcl_host_compute_admit() delegates it to zcl_contrib_host_guard_eval()
 * (tools/command/native_contrib_host_guard.c). */
#ifndef ZCL_NATIVE_HOST_COMPUTE_POLICY_H
#define ZCL_NATIVE_HOST_COMPUTE_POLICY_H

#include <stdbool.h>
#include <stddef.h>

/* Typed refusal codes written by zcl_host_compute_admit(). */
#define ZCL_HOST_POLICY_PAUSED_CODE "HOST_POLICY_PAUSED"
#define ZCL_HOST_POLICY_TASK_DENIED_CODE "HOST_POLICY_TASK_DENIED"
#define ZCL_HOST_POLICY_AT_CAPACITY_CODE "HOST_POLICY_AT_CAPACITY"
#define ZCL_HOST_POLICY_GUARD_YIELD_CODE "HOST_POLICY_GUARD_YIELD"
#define ZCL_HOST_POLICY_BAD_ARGS_CODE "HOST_POLICY_BAD_ARGS"

/* Inclusive field bounds; the defaults fill every field. */
#define ZCL_HOST_POLICY_JOBS_MIN 0
#define ZCL_HOST_POLICY_JOBS_MAX 64
#define ZCL_HOST_POLICY_LOAD_MIN 10
#define ZCL_HOST_POLICY_LOAD_MAX 100
#define ZCL_HOST_POLICY_QUIET_MAX 16
#define ZCL_HOST_POLICY_CSV_MAX 160
#define ZCL_HOST_POLICY_PATH_MAX 4096
#define ZCL_HOST_POLICY_MSG_MAX 192
#define ZCL_HOST_POLICY_DEFAULT_CSV \
    "build,dev-bin,lint,lint-fast-preflight,test,ai"

/* Persisted policy (zcl.host_compute_policy.v1). quiet_hours is "" (the
 * window is off) or one strict "HH:MM-HH:MM" local window. allowed_tasks
 * is a CSV of task names; the default admits every known task. */
struct zcl_host_compute_policy {
    bool paused;
    int max_concurrent_jobs; /* 0..64; 0 denies every remote job */
    int max_load_pct;        /* 10..100 whole-machine load ceiling */
    int min_ram_mib;         /* available-RAM floor, >= 0 */
    char quiet_hours[ZCL_HOST_POLICY_QUIET_MAX + 1];
    char allowed_tasks[ZCL_HOST_POLICY_CSV_MAX + 1];
};

/* One bounded machine sample. Guard passthrough fields keep the
 * zcl_contrib_host_guard_snapshot semantics: -1 means this host cannot
 * answer, and unknown never blocks. running_jobs counts jobs with a live
 * recorded pid under the dev job state root (-1 unknown). */
struct zcl_host_compute_snapshot {
    int running_jobs;
    int local_minute_of_day; /* 0..1439, -1 unknown */
    int on_battery;          /* 1 discharging, 0 on AC, -1 unknown */
    int host_load_pct;       /* 0..1000 thousandths, -1 unknown */
    int ram_avail_mb;        /* >= 0, -1 unknown */
    int disk_free_gb;        /* >= 0, -1 unknown */
};

struct zcl_command_request;
struct zcl_command_reply;

/* The policy file path: the test override when set, else
 * <platform state root>/host-compute-policy.json. */
bool zcl_host_compute_policy_path(char *out, size_t cap);
/* Isolated tests point the policy at their own fixture; NULL restores. */
void zcl_host_compute_policy_set_test_path(const char *path);

void zcl_host_compute_policy_default(struct zcl_host_compute_policy *pol);
/* Fill *pol with the persisted policy (defaults for absent fields) and
 * *file_exists (may be NULL) with whether a policy file exists. False
 * only when a policy file exists but is unreadable or malformed; the
 * caller then refuses rather than guessing. */
bool zcl_host_compute_policy_load(struct zcl_host_compute_policy *pol,
                                  bool *file_exists);
/* Persist atomically (temp file + rename, 0600). */
bool zcl_host_compute_policy_save(const struct zcl_host_compute_policy *pol);

/* Live jobs under the dev job state root (pid file present, pid alive);
 * -1 when the root cannot be listed. Declared here because it is the
 * running_jobs snapshot field; defined in native_dev_job_cancel.c, which
 * owns dev-job process observation. */
int zcl_host_compute_running_jobs(void);

/* Pure admission evaluation. Order: paused, task allowlist, concurrent
 * capacity, then the contrib host guard (quiet hours, battery, load,
 * RAM/disk floors). True admits; false writes the typed refusal code
 * (ZCL_HOST_POLICY_*_CODE) and a one-line message. Unknown snapshot
 * fields never block; a NULL policy or snapshot fails closed. */
bool zcl_host_compute_admit(const struct zcl_host_compute_policy *pol,
                            const struct zcl_host_compute_snapshot *snap,
                            const char *task,
                            char *refusal_code, size_t code_cap,
                            char *refusal_msg, size_t msg_cap);

/* ops.host.policy: show the policy, set fields, pause or resume. */
void zcl_native_handle_ops_host_policy(const struct zcl_command_request *,
                                       struct zcl_command_reply *);

#endif

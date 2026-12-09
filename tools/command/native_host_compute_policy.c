/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ops.host.policy: the machine owner's admission policy for compute jobs
 * this machine runs for others. One 0600 JSON file under the platform
 * state root, written atomically; one pure evaluation against one bounded
 * snapshot; guard math delegated to native_contrib_host_guard.c. The
 * live running-job count (a snapshot field) is defined with the other
 * dev-job process observation, in native_dev_job_cancel.c. */

#include "command/native_host_compute_policy.h"

#include "command/native_command.h"
#include "command/native_contrib_host_guard.h"
#include "command/native_dev_job.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/os_proc.h"
#include "platform/state_root.h"

#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

#define HCP_FILE_MAX 4096u
#define HCP_JSON_MAX 512u
#define HCP_TOKEN_MAX 32

static char g_test_path[ZCL_HOST_POLICY_PATH_MAX];

void zcl_host_compute_policy_set_test_path(const char *path)
{
    if (!path || !path[0] || strlen(path) >= sizeof(g_test_path))
        g_test_path[0] = '\0';
    else
        (void)snprintf(g_test_path, sizeof(g_test_path), "%s", path);
}

bool zcl_host_compute_policy_path(char *out, size_t cap)
{
    char state[ZCL_HOST_POLICY_PATH_MAX];
    int n = g_test_path[0]
                ? snprintf(out, cap, "%s", g_test_path)
                : (platform_state_root(state, sizeof(state))
                       ? snprintf(out, cap, "%s/host-compute-policy.json",
                                  state)
                       : -1);
    return n > 0 && (size_t)n < cap;
}

void zcl_host_compute_policy_default(struct zcl_host_compute_policy *pol)
{
    if (!pol)
        return;
    pol->paused = false;
    pol->max_concurrent_jobs = 2;
    pol->max_load_pct = 85;
    pol->min_ram_mib = 1024;
    pol->quiet_hours[0] = '\0';
    (void)snprintf(pol->allowed_tasks, sizeof(pol->allowed_tasks), "%s",
                   ZCL_HOST_POLICY_DEFAULT_CSV);
}

static bool hcp_file_exists(const char *path)
{
#if !defined(_WIN32)
    struct stat st;
    return stat(path, &st) == 0;
#else
    FILE *f = fopen(path, "rb");
    if (f)
        (void)fclose(f);
    return f != NULL;
#endif
}

/* The whole policy file, or false when unreadable or over budget. */
static bool hcp_read_text(const char *path, char *buf, size_t cap,
                          size_t *len)
{
    FILE *f = fopen(path, "rb");
    size_t got = 0;
    bool ok = f != NULL;
    if (ok) {
        got = fread(buf, 1, cap - 1, f);
        ok = ferror(f) == 0 && fgetc(f) == EOF && fclose(f) == 0;
        buf[got] = '\0';
    }
    *len = got;
    return ok && got > 0;
}

static bool hcp_write_file(const char *path, const char *text)
{
    char tmp[ZCL_HOST_POLICY_PATH_MAX + 32];
    FILE *f;
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%llu", path,
                     (unsigned long long)os_proc_current_pid());
    bool ok = n > 0 && (size_t)n < sizeof(tmp);
    if (!ok || !(f = fopen(tmp, "w")))
        return false;
    bool wrote = fputs(text, f) >= 0;
    ok = fclose(f) == 0 && wrote;
#if !defined(_WIN32)
    ok = ok && chmod(tmp, 0600) == 0;
#else
    if (ok)
        (void)remove(path);
#endif
    ok = ok && rename(tmp, path) == 0;
    if (!ok)
        (void)remove(tmp);
    return ok;
}

static bool hcp_token_ok(const char *s, size_t n)
{
    if (!n || n > HCP_TOKEN_MAX)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_'))
            return false;
    }
    return true;
}

static bool hcp_parse_ints(const struct json_value *root,
                           struct zcl_host_compute_policy *pol)
{
    static const struct { const char *key; int lo, hi; } ints[] = {
        {"max_concurrent_jobs", ZCL_HOST_POLICY_JOBS_MIN,
         ZCL_HOST_POLICY_JOBS_MAX},
        {"max_load_pct", ZCL_HOST_POLICY_LOAD_MIN, ZCL_HOST_POLICY_LOAD_MAX},
        {"min_ram_mib", 0, 1024 * 1024},
    };
    int *dst[] = {&pol->max_concurrent_jobs, &pol->max_load_pct,
                  &pol->min_ram_mib};
    for (size_t i = 0; i < 3; i++) {
        const struct json_value *v = json_get(root, ints[i].key);
        int64_t n;
        if (!v || v->type == JSON_NULL)
            continue;
        if (v->type != JSON_INT || (n = json_get_int(v)) < ints[i].lo ||
            n > ints[i].hi)
            return false;
        *dst[i] = (int)n;
    }
    return true;
}

static bool hcp_parse_csv(const char *s, char *out, size_t cap)
{
    size_t at = 0, start = 0;
    if (strcmp(s, "none") == 0)
        s = ZCL_HOST_POLICY_DEFAULT_CSV;
    if (!s[0] || strlen(s) >= cap)
        return false;
    for (;;) {
        if (s[at] == ',' || !s[at]) {
            if (!hcp_token_ok(s + start, at - start))
                return false;
            if (!s[at])
                break;
            start = at + 1;
        }
        at++;
    }
    (void)snprintf(out, cap, "%s", s);
    return true;
}

static bool hcp_parse_quiet(const struct json_value *v,
                            struct zcl_host_compute_policy *pol)
{
    if (!v || v->type == JSON_NULL)
        return true;
    if (v->type != JSON_STR)
        return false;
    const char *s = json_get_str(v);
    if (strcmp(s, "none") == 0)
        s = "";
    if (s[0] && !zcl_contrib_host_quiet_hours_parse(s, NULL, NULL))
        return false;
    (void)snprintf(pol->quiet_hours, sizeof(pol->quiet_hours), "%s", s);
    return true;
}

/* Parse every policy field: absent keeps the current value, malformed
 * (wrong type, out of bounds, bad CSV token) refuses the whole document.
 * "none" is the input spelling of each optional field's default. */
static bool hcp_parse(const struct json_value *root,
                      struct zcl_host_compute_policy *pol)
{
    if (!hcp_parse_ints(root, pol))
        return false;
    const struct json_value *v = json_get(root, "paused");
    if (v && v->type != JSON_NULL) {
        if (v->type != JSON_BOOL)
            return false;
        pol->paused = json_get_bool(v);
    }
    if (!hcp_parse_quiet(json_get(root, "quiet_hours"), pol))
        return false;
    v = json_get(root, "allowed_tasks");
    if (v && v->type != JSON_NULL) {
        if (v->type != JSON_STR ||
            !hcp_parse_csv(json_get_str(v), pol->allowed_tasks,
                           sizeof(pol->allowed_tasks)))
            return false;
    }
    return true;
}

bool zcl_host_compute_policy_load(struct zcl_host_compute_policy *pol,
                                  bool *file_exists)
{
    char path[ZCL_HOST_POLICY_PATH_MAX], text[HCP_FILE_MAX];
    size_t len = 0;
    struct json_value root;
    bool exists, ok = true;
    if (file_exists)
        *file_exists = false;
    if (!pol || !zcl_host_compute_policy_path(path, sizeof(path)))
        return false;
    zcl_host_compute_policy_default(pol);
    exists = hcp_file_exists(path);
    if (file_exists)
        *file_exists = exists;
    if (!exists)
        return true;
    if (!hcp_read_text(path, text, sizeof(text), &len))
        return false;
    json_init(&root);
    ok = json_read(&root, text, len) && hcp_parse(&root, pol);
    json_free(&root);
    return ok;
}

bool zcl_host_compute_policy_save(const struct zcl_host_compute_policy *pol)
{
    char path[ZCL_HOST_POLICY_PATH_MAX], text[HCP_JSON_MAX];
    struct json_value root;
    size_t n;
    bool ok;
    if (!pol || !zcl_host_compute_policy_path(path, sizeof(path)))
        return false;
    json_init(&root);
    json_set_object(&root);
    ok = json_push_kv_bool(&root, "paused", pol->paused) &&
         json_push_kv_int(&root, "max_concurrent_jobs",
                          pol->max_concurrent_jobs) &&
         json_push_kv_int(&root, "max_load_pct", pol->max_load_pct) &&
         json_push_kv_int(&root, "min_ram_mib", pol->min_ram_mib) &&
         json_push_kv_str(&root, "quiet_hours", pol->quiet_hours) &&
         json_push_kv_str(&root, "allowed_tasks", pol->allowed_tasks);
    n = ok ? json_write(&root, text, sizeof(text)) : 0;
    json_free(&root);
    return n > 0 && n < sizeof(text) && hcp_write_file(path, text);
}

/* --- pure admission ------------------------------------------------------- */

static bool hcp_refuse(char *code, size_t code_cap, char *msg,
                       size_t msg_cap, const char *why_code, const char *why)
{
    if (code && code_cap)
        (void)snprintf(code, code_cap, "%s", why_code);
    if (msg && msg_cap)
        (void)snprintf(msg, msg_cap, "%s", why);
    return false;
}

static bool hcp_task_allowed(const char *csv, const char *task)
{
    size_t task_len = task ? strlen(task) : 0;
    const char *at = csv;
    if (!hcp_token_ok(task, task_len))
        return false;
    while (*at) {
        const char *end = strchr(at, ',');
        size_t len = end ? (size_t)(end - at) : strlen(at);
        if (len == task_len && memcmp(at, task, len) == 0)
            return true;
        if (!end)
            break;
        at = end + 1;
    }
    return false;
}

static bool hcp_check_guard(const struct zcl_host_compute_policy *pol,
                            const struct zcl_host_compute_snapshot *snap,
                            char *refusal_code, size_t code_cap,
                            char *refusal_msg, size_t msg_cap)
{
    struct zcl_contrib_host_guard_cfg cfg;
    struct zcl_contrib_host_snapshot guard;
    struct zcl_contrib_host_guard_verdict verdict;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.quiet_hours_local, pol->quiet_hours,
           sizeof(cfg.quiet_hours_local));
    cfg.max_host_load_pct = pol->max_load_pct;
    cfg.min_local_verify_ram_mb = pol->min_ram_mib;
    cfg.want_local_verify = true;
    guard.local_minute_of_day = snap->local_minute_of_day;
    guard.on_battery = snap->on_battery;
    guard.host_load_pct = snap->host_load_pct;
    guard.ram_avail_mb = snap->ram_avail_mb;
    guard.disk_free_gb = snap->disk_free_gb;
    zcl_contrib_host_guard_eval(&cfg, &guard, &verdict);
    if (!verdict.allow || verdict.downgrade_to_offload) {
        char why[ZCL_HOST_POLICY_MSG_MAX];
        (void)snprintf(why, sizeof(why), "host guard yield: %s",
                       verdict.reason);
        return hcp_refuse(refusal_code, code_cap, refusal_msg, msg_cap,
                          ZCL_HOST_POLICY_GUARD_YIELD_CODE, why);
    }
    return true;
}

bool zcl_host_compute_admit(const struct zcl_host_compute_policy *pol,
                            const struct zcl_host_compute_snapshot *snap,
                            const char *task, char *refusal_code,
                            size_t code_cap, char *refusal_msg,
                            size_t msg_cap)
{
    if (!pol || !snap)
        return hcp_refuse(refusal_code, code_cap, refusal_msg, msg_cap,
                          ZCL_HOST_POLICY_BAD_ARGS_CODE, "bad arguments");
    if (pol->paused)
        return hcp_refuse(refusal_code, code_cap, refusal_msg, msg_cap,
                          ZCL_HOST_POLICY_PAUSED_CODE,
                          "the host compute policy is paused");
    if (!hcp_task_allowed(pol->allowed_tasks, task))
        return hcp_refuse(refusal_code, code_cap, refusal_msg, msg_cap,
                          ZCL_HOST_POLICY_TASK_DENIED_CODE,
                          "the task is not in allowed_tasks");
    if (pol->max_concurrent_jobs <= 0 ||
        (snap->running_jobs >= 0 &&
         snap->running_jobs >= pol->max_concurrent_jobs)) {
        char why[96];
        (void)snprintf(why, sizeof(why),
                       "%d running jobs meet max_concurrent_jobs %d",
                       snap->running_jobs >= 0 ? snap->running_jobs : 0,
                       pol->max_concurrent_jobs);
        return hcp_refuse(refusal_code, code_cap, refusal_msg, msg_cap,
                          ZCL_HOST_POLICY_AT_CAPACITY_CODE, why);
    }
    if (!hcp_check_guard(pol, snap, refusal_code, code_cap, refusal_msg,
                         msg_cap))
        return false;
    if (refusal_code && code_cap)
        refusal_code[0] = '\0';
    if (refusal_msg && msg_cap)
        refusal_msg[0] = '\0';
    return true;
}

/* --- the command handler -------------------------------------------------- */

static void hcp_fail(struct zcl_command_reply *reply, const char *code,
                     const char *msg)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "normalize",
                           false, false, msg, "ops.host.policy");
}

static void hcp_reply(struct zcl_command_reply *reply,
                      const struct zcl_host_compute_policy *pol, bool exists)
{
    json_set_object(&reply->data);
    (void)json_push_kv_bool(&reply->data, "paused", pol->paused);
    (void)json_push_kv_int(&reply->data, "max_concurrent_jobs",
                           pol->max_concurrent_jobs);
    (void)json_push_kv_int(&reply->data, "max_load_pct", pol->max_load_pct);
    (void)json_push_kv_int(&reply->data, "min_ram_mib", pol->min_ram_mib);
    (void)json_push_kv_str(&reply->data, "quiet_hours", pol->quiet_hours);
    (void)json_push_kv_str(&reply->data, "allowed_tasks", pol->allowed_tasks);
    (void)json_push_kv_bool(&reply->data, "policy_file_exists", exists);
    (void)json_push_kv_int(&reply->data, "running_jobs",
                           zcl_host_compute_running_jobs());
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}

void zcl_native_handle_ops_host_policy(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    const struct json_value *in = request ? request->input : NULL;
    const char *action = zcl_dev_job_str(json_get(in, "action"));
    struct zcl_host_compute_policy pol;
    bool exists = false;
    if (!reply)
        return;
    if (!action) {
        hcp_fail(reply, "INVALID_INPUT",
                 "action is required: show, set, pause or resume");
        return;
    }
    if (!zcl_host_compute_policy_load(&pol, &exists)) {
        hcp_fail(reply, "POLICY_UNREADABLE",
                 "the policy file exists but could not be read or parsed");
        return;
    }
    if (!strcmp(action, "show")) {
        hcp_reply(reply, &pol, exists);
        return;
    }
    if (!strcmp(action, "pause") || !strcmp(action, "resume"))
        pol.paused = action[0] == 'p';
    else if (!strcmp(action, "set")) {
        if (!in || !hcp_parse(in, &pol)) {
            hcp_fail(reply, "INVALID_INPUT",
                     "set fields must be typed and within bounds");
            return;
        }
    } else {
        hcp_fail(reply, "INVALID_INPUT",
                 "action must be show, set, pause or resume");
        return;
    }
    if (!zcl_host_compute_policy_save(&pol)) {
        hcp_fail(reply, "POLICY_WRITE_FAILED",
                 "the policy file could not be written atomically");
        return;
    }
    hcp_reply(reply, &pol, true);
}

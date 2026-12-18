/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Native command handler for dev.fleet.fanout. Validates inputs,
 *          builds a deterministic LPT multi-host plan, dispatches non-dry-run
 *          slices through dev.fleet.job, and emits zcl.fleet_fanout.v1 JSON
 *          with a concise ASCII screen summary. */

#include "native_dev_fleet_fanout_internal.h"

#include "command/native_command.h"
#include "config/boot_mesh_status_compute.h"
#include "json/json.h"
#include "platform/disk_space.h"

#include <stdio.h>
#include <string.h>

struct ff_req_args {
    struct fleet_fanout_exec_opts exec;
    const struct json_value *tasks;
    struct fleet_fanout_task task_defaults;
    uint32_t min_spare_pct;
    bool dry_run;
    bool needs_disk;
};

enum { FF_MAX_RAM_MIB = 1048576 };

static void ff_fail(struct zcl_command_reply *reply, const char *code,
                    const char *why)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "validate",
                           false, false, why, "dev.fleet.fanout");
}

static bool ff_copy_opt_str(const struct json_value *in, const char *key,
                            char *dst, size_t cap)
{
    bool ok = true;
    const char *s = zcl_fleet_fanout_opt_str(in, key, &ok);
    if (!ok) return false;
    if (!s || !s[0]) return true;
    int n = snprintf(dst, cap, "%s", s);
    return n >= 0 && (size_t)n < cap;
}

static bool ff_parse_exec_opts(const struct json_value *in,
                               struct fleet_fanout_exec_opts *exec,
                               struct zcl_command_reply *reply)
{
    bool ok = ff_copy_opt_str(in, "cwd", exec->cwd, sizeof(exec->cwd)) &&
              ff_copy_opt_str(in, "expected_head", exec->expected_head,
                              sizeof(exec->expected_head)) &&
              ff_copy_opt_str(in, "peer_binary", exec->peer_binary,
                              sizeof(exec->peer_binary)) &&
              ff_copy_opt_str(in, "transport", exec->transport,
                              sizeof(exec->transport));
    if (!ok) ff_fail(reply, "INVALID_INPUT", "malformed execution option string");
    return ok;
}

static bool ff_parse_kind(const char *kind, struct ff_req_args *a,
                          struct zcl_command_reply *reply)
{
    const char *k = (kind && kind[0]) ? kind : "test";
    if (strcmp(k, "test") != 0 && strcmp(k, "build") != 0 &&
        strcmp(k, "ai") != 0) {
        ff_fail(reply, "INVALID_KIND", "kind must be test, build, or ai");
        return false;
    }
    memcpy(a->exec.kind, k, strlen(k) + 1u);
    a->task_defaults.requires_c23 = strcmp(k, "ai") != 0;
    a->task_defaults.requires_ai |= strcmp(k, "ai") == 0;
    return true;
}

static const char *ff_task_requirements(const struct json_value *in,
                                        struct fleet_fanout_task *task)
{
    const struct json_value *v = json_get(in, "required_os");
    if (v && (v->type != JSON_STR ||
              !zcl_fleet_fanout_normalize_os(json_get_str(v), task->required_os,
                                             sizeof(task->required_os))))
        return "required_os must be an OS token of at most 31 characters or an empty string";
    v = json_get(in, "required_toolchain_fp");
    if (v && (v->type != JSON_STR ||
              !zcl_fleet_fanout_normalize_toolchain(json_get_str(v), task->required_toolchain_fp)))
        return "required_toolchain_fp must be exactly 64 hexadecimal characters or an empty string";
    v = json_get(in, "min_disk_free_mb");
    if (v) {
        if (v->type != JSON_INT || json_get_int(v) < 0)
            return "min_disk_free_mb must be a non-negative integer";
        task->min_disk_free_mb = (uint64_t)json_get_int(v);
    }
    return NULL;
}

static bool ff_parse_args(const struct json_value *in, struct ff_req_args *a,
                          struct zcl_command_reply *reply)
{
    memset(a, 0, sizeof(*a));
    if (!in || in->type != JSON_OBJ) {
        ff_fail(reply, "INVALID_INPUT", "input must be a JSON object");
        return false;
    }
    bool ok = true;
    const char *kind = zcl_fleet_fanout_opt_str(in, "kind", &ok);
    a->tasks = json_get(in, "tasks");
    const char *arch = zcl_fleet_fanout_opt_str(in, "arch", &ok);
    int64_t spare = zcl_fleet_fanout_opt_int(
        in, "min_spare_pct", FLEET_FANOUT_DEFAULT_MIN_SPARE_PCT, &ok);
    int64_t ram = zcl_fleet_fanout_opt_int(in, "min_ram_mb", 0, &ok);
    a->dry_run = zcl_fleet_fanout_opt_bool(in, "dry_run", false, &ok);
    a->task_defaults.requires_ai = zcl_fleet_fanout_opt_bool(in, "require_ai", false, &ok);
    if (!ok) {
        ff_fail(reply, "INVALID_INPUT", "malformed input field type");
        return false;
    }
    if (!ff_parse_kind(kind, a, reply)) return false;
    if (spare < 0 || spare > (int64_t)FLEET_FANOUT_MAX_MIN_SPARE_PCT ||
        ram < 0 || ram > FF_MAX_RAM_MIB) {
        ff_fail(reply, "INVALID_INPUT",
                "min_spare_pct (0..90) or min_ram_mb out of range");
        return false;
    }
    char *required_arch = a->task_defaults.required_arch;
    if (arch && arch[0]) {
        if (!zcl_fleet_fanout_clean_token(arch, sizeof(a->task_defaults.required_arch) - 1u)) {
            ff_fail(reply, "INVALID_INPUT", "invalid arch token");
            return false;
        }
        memcpy(required_arch, arch, strlen(arch) + 1u);
    }
    a->min_spare_pct = (uint32_t)spare;
    a->task_defaults.min_ram_mb = (uint64_t)ram;
    const char *why = ff_task_requirements(in, &a->task_defaults);
    if (why) {
        ff_fail(reply, "INVALID_INPUT", why);
        return false;
    }
    return ff_parse_exec_opts(in, &a->exec, reply);
}

static size_t ff_trim_segment(const char **start, const char *end)
{
    const char *p = *start;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    while (end > p && (end[-1] == ' ' || end[-1] == '\t')) end--;
    *start = p;
    return (size_t)(end - p);
}

static bool ff_parse_tasks_csv(const char *csv, const struct fleet_fanout_task *defaults,
                               struct fleet_fanout_task *tasks, size_t *count_out)
{
    if (!csv || strlen(csv) > 8191u)
        return false;
    size_t count = 0;
    const char *p = csv;
    for (;;) {
        const char *comma = strchr(p, ',');
        const char *seg_end = comma ? comma : p + strlen(p);
        size_t len = ff_trim_segment(&p, seg_end);
        if (len == 0 || len >= sizeof(tasks[0].name) ||
            count >= FLEET_FANOUT_MAX_TASKS)
            return false;
        struct fleet_fanout_task *t = &tasks[count++];
        *t = *defaults;
        memcpy(t->name, p, len);
        if (!zcl_fleet_fanout_clean_token(t->name, sizeof(t->name) - 1u))
            return false;
        if (!comma) break;
        p = comma + 1;
    }
    *count_out = count;
    return count > 0;
}

static bool ff_task_keys_valid(const struct json_value *row)
{
    for (size_t i = 0; i < json_size(row); i++) {
        const char *key = row->keys[i];
        if (strcmp(key, "name") && strcmp(key, "required_os") &&
            strcmp(key, "required_toolchain_fp") && strcmp(key, "min_disk_free_mb") &&
            strcmp(key, "read_mask") && strcmp(key, "write_mask") &&
            strcmp(key, "read_paths") && strcmp(key, "write_paths") &&
            strcmp(key, "critical_path_ms") && strcmp(key, "min_ram_mb"))
            return false;
        if (json_get(row, key) != &row->children[i])
            return false;
    }
    return true;
}

static bool ff_normalize_path(const char *src, char *out)
{
    if (*src == '/' || strchr(src, '\\'))
        return false;
    size_t used = 0;
    while (*src) {
        size_t len = strcspn(src, "/");
        if (len == 2 && src[0] == '.' && src[1] == '.')
            return false;
        if (len && !(len == 1 && *src == '.')) {
            if (!used && len >= 2 && src[1] == ':')
                return false;
            if (used) out[used++] = '/';
            memcpy(out + used, src, len);
            used += len;
        }
        src += len;
        src += strspn(src, "/");
    }
    out[used] = '\0';
    return used != 0;
}

static const char *ff_parse_paths(struct zcl_command_reply *reply,
                                  const struct json_value *list,
                                  struct fleet_fanout_paths *paths)
{
    if (!list) return NULL;
    if (list->type != JSON_ARR || json_size(list) > FLEET_FANOUT_MAX_PATHS)
        return "read_paths and write_paths must be arrays of at most 16 paths each";
    for (size_t i = 0; i < json_size(list); i++) {
        const struct json_value *item = json_at(list, i);
        const char *src = item->type == JSON_STR ? json_get_str(item) : NULL;
        if (!src || strlen(src) > FLEET_FANOUT_MAX_PATH_BYTES)
            return "each task path must be a string of at most 1024 bytes";
        char *path = zcl_reply_alloc(reply, strlen(src) + 1u, "fanout_path");
        if (!path) return "unable to allocate fanout task path";
        if (!ff_normalize_path(src, path))
            return "task paths must be nonempty repo-relative paths without '..' or backslashes";
        paths->items[paths->count++] = path;
    }
    return NULL;
}

static const char *ff_parse_task_fields(struct zcl_command_reply *reply,
                                        const struct json_value *row,
                                        struct fleet_fanout_task *task)
{
    const char *keys[] = {"read_mask", "write_mask", "critical_path_ms"};
    uint64_t *fields[] = {&task->read_mask, &task->write_mask, &task->critical_path_ms};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        const struct json_value *v = json_get(row, keys[i]);
        if (!v) continue;
        if (v->type != JSON_INT || json_get_int(v) < 0)
            return "task masks and critical_path_ms must be nonnegative integers";
        *fields[i] = (uint64_t)json_get_int(v);
    }
    const struct json_value *ram = json_get(row, "min_ram_mb");
    if (ram) {
        if (ram->type != JSON_INT || json_get_int(ram) < (int64_t)task->min_ram_mb ||
            json_get_int(ram) > FF_MAX_RAM_MIB)
            return "task min_ram_mb must be an integer from the batch minimum to 1048576";
        task->min_ram_mb = (uint64_t)json_get_int(ram);
    }
    const char *why = ff_task_requirements(row, task);
    if (!why) why = ff_parse_paths(reply, json_get(row, "read_paths"), &task->read_paths);
    if (!why) why = ff_parse_paths(reply, json_get(row, "write_paths"), &task->write_paths);
    return why;
}

static const char *ff_parse_tasks(struct zcl_command_reply *reply, const struct ff_req_args *a,
                                  struct fleet_fanout_task *tasks, size_t *count_out)
{
    const struct json_value *list = a->tasks;
    if (!list || list->type != JSON_ARR) {
        if (ff_parse_tasks_csv(json_get_str(list), &a->task_defaults, tasks, count_out))
            return NULL;
        return "tasks must be a non-empty comma-separated list or an array of task objects";
    }
    size_t count = json_size(list);
    if (count == 0 || count > FLEET_FANOUT_MAX_TASKS)
        return "tasks must contain 1 to 256 task objects";
    for (size_t i = 0; i < count; i++) {
        const struct json_value *row = json_at(list, i);
        const char *name = json_get_str(json_get(row, "name"));
        if (!zcl_fleet_fanout_clean_token(name, sizeof(tasks[i].name) - 1u))
            return "each task object must have a valid name";
        if (!ff_task_keys_valid(row))
            return "task objects must use unique supported fields";
        tasks[i] = a->task_defaults;
        memcpy(tasks[i].name, name, strlen(name) + 1u);
        const char *why = ff_parse_task_fields(reply, row, &tasks[i]);
        if (why)
            return why;
    }
    *count_out = count;
    return NULL;
}

static bool ff_push_assignments(struct json_value *data,
                                const struct fleet_fanout_machine *machines,
                                const struct fleet_fanout_task *tasks,
                                const struct fleet_fanout_plan *plan)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    bool ok = true;
    for (size_t i = 0; ok && i < plan->assignment_count; i++) {
        const struct fleet_fanout_assignment *a = &plan->assignments[i];
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        ok = json_push_kv_str(&row, "task", tasks[a->task_index].name) &&
             json_push_kv_int(&row, "weight_ms", (int64_t)tasks[a->task_index].weight_ms) &&
             json_push_kv_str(&row, "machine", machines[a->machine_index].id) &&
             json_push_kv_str(&row, "os", machines[a->machine_index].os) &&
             json_push_kv_bool(&row, "is_local", machines[a->machine_index].is_local) &&
             json_push_kv_int(&row, "predicted_finish_ms", (int64_t)a->predicted_finish_ms) &&
             json_push_back(&arr, &row);
        json_free(&row);
    }
    ok = ok && json_push_kv(data, "assignments", &arr);
    json_free(&arr);
    return ok;
}

static bool ff_push_one_slice(struct json_value *arr,
                              const struct fleet_fanout_machine *machines,
                              const struct fleet_fanout_task *tasks,
                              const struct fleet_fanout_plan *plan, size_t m)
{
    struct json_value row, tarr;
    json_init(&row);
    json_set_object(&row);
    json_init(&tarr);
    json_set_array(&tarr);
    bool ok = true;
    for (size_t i = 0; ok && i < plan->assignment_count; i++) {
        if (plan->assignments[i].machine_index != m) continue;
        struct json_value s;
        json_init(&s);
        json_set_str(&s, tasks[plan->assignments[i].task_index].name);
        ok = json_push_back(&tarr, &s);
        json_free(&s);
    }
    ok = ok && json_push_kv_str(&row, "machine", machines[m].id) &&
         json_push_kv_str(&row, "os", machines[m].os) &&
         json_push_kv_bool(&row, "is_local", machines[m].is_local) &&
         json_push_kv_int(&row, "task_count", (int64_t)plan->machine_task_count[m]) &&
         json_push_kv_int(&row, "predicted_load_ms", (int64_t)plan->machine_load_ms[m]) &&
         json_push_kv(&row, "tasks", &tarr) && json_push_back(arr, &row);
    json_free(&tarr);
    json_free(&row);
    return ok;
}

static bool ff_push_machine_slices(struct json_value *data,
                                   const struct fleet_fanout_machine *machines,
                                   const struct fleet_fanout_task *tasks,
                                   const struct fleet_fanout_plan *plan)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    bool ok = true;
    for (size_t m = 0; ok && m < plan->machine_count; m++) {
        if (plan->machine_task_count[m] > 0)
            ok = ff_push_one_slice(&arr, machines, tasks, plan, m);
    }
    ok = ok && json_push_kv(data, "machine_slices", &arr);
    json_free(&arr);
    return ok;
}

static bool ff_push_skipped(struct json_value *data,
                            const struct fleet_fanout_machine *machines,
                            const struct fleet_fanout_plan *plan)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    bool ok = true;
    for (size_t i = 0; ok && i < plan->skipped_machines; i++) {
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        ok = json_push_kv_str(&row, "machine", plan->skipped[i].id) &&
             json_push_kv_str(&row, "os", machines[plan->skipped[i].machine_index].os) &&
             json_push_kv_str(&row, "reason", plan->skipped[i].reason) &&
             json_push_back(&arr, &row);
        json_free(&row);
    }
    ok = ok && json_push_kv(data, "skipped", &arr);
    json_free(&arr);
    return ok;
}

static bool ff_push_exec_row(struct json_value *arr,
                             const struct fleet_fanout_machine *machines,
                             const struct fleet_fanout_task *tasks,
                             const struct fleet_fanout_slice_result *r)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    bool ok = json_push_kv_str(&row, "task", tasks[r->task_index].name) &&
              json_push_kv_str(&row, "machine", machines[r->machine_index].id) &&
              json_push_kv_bool(&row, "is_local", machines[r->machine_index].is_local) &&
              json_push_kv_bool(&row, "ok", r->ok) &&
              json_push_kv_int(&row, "exit_code", r->exit_code) &&
              json_push_kv_int(&row, "wall_ms", r->wall_ms) &&
              json_push_kv_str(&row, "state", r->state);
    if (ok && r->job_id[0]) ok = json_push_kv_str(&row, "job_id", r->job_id);
    if (ok && !r->ok && r->error_code[0])
        ok = json_push_kv_str(&row, "error_code", r->error_code);
    ok = ok && json_push_back(arr, &row);
    json_free(&row);
    return ok;
}

static bool ff_push_exec_results(struct json_value *data,
                                 const struct fleet_fanout_machine *machines,
                                 const struct fleet_fanout_task *tasks,
                                 const struct fleet_fanout_exec_report *rep)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    bool ok = true;
    for (size_t i = 0; ok && i < rep->slice_count; i++)
        ok = ff_push_exec_row(&arr, machines, tasks, &rep->slices[i]);
    ok = ok && json_push_kv_int(data, "actual_makespan_ms", rep->actual_makespan_ms) &&
         json_push_kv(data, "results", &arr);
    json_free(&arr);
    return ok;
}

static bool ff_emit_metrics(struct json_value *d, const struct ff_req_args *args,
                            const struct fleet_fanout_plan *plan,
                            size_t task_count, size_t used, const char *summary)
{
    bool ok = json_push_kv_str(d, "schema", "zcl.fleet_fanout.v1") &&
              json_push_kv_str(d, "kind", args->exec.kind) &&
              json_push_kv_bool(d, "dry_run", args->dry_run) &&
              json_push_kv_int(d, "min_spare_pct", args->min_spare_pct) &&
              json_push_kv_bool(d, "fell_back_to_local", plan->fell_back_to_local) &&
              json_push_kv_int(d, "eligible_machines", (int64_t)plan->eligible_machines) &&
              json_push_kv_int(d, "skipped_machines", (int64_t)plan->skipped_machines);
    if (!ok) return false;
    return json_push_kv_int(d, "machines_used", (int64_t)used) &&
           json_push_kv_int(d, "task_count", (int64_t)task_count) &&
           json_push_kv_int(d, "unassigned_count", (int64_t)plan->unassigned_count) &&
           json_push_kv_int(d, "local_only_ms", (int64_t)plan->local_only_ms) &&
           json_push_kv_int(d, "predicted_makespan_ms", (int64_t)plan->predicted_makespan_ms) &&
           json_push_kv_int(d, "predicted_speedup_pct", plan->predicted_speedup_pct) &&
           json_push_kv_str(d, "screen_summary", summary);
}

static bool ff_emit_reply(struct zcl_command_reply *reply,
                          const struct ff_req_args *args,
                          const struct fleet_fanout_machine *machines,
                          const struct fleet_fanout_task *tasks,
                          size_t task_count,
                          const struct fleet_fanout_plan *plan,
                          const struct fleet_fanout_exec_report *rep)
{
    size_t used = 0;
    for (size_t i = 0; i < plan->machine_count; i++) {
        if (plan->machine_task_count[i] > 0) used++;
    }
    char summary[512] = {0};
    (void)zcl_fleet_fanout_format_summary(machines, plan, args->exec.kind,
                                          args->dry_run, summary, sizeof(summary));
    struct json_value *d = &reply->data;
    bool ok = ff_emit_metrics(d, args, plan, task_count, used, summary) &&
              ff_push_assignments(d, machines, tasks, plan) &&
              ff_push_machine_slices(d, machines, tasks, plan) &&
              ff_push_skipped(d, machines, plan);
    if (ok && rep) ok = ff_push_exec_results(d, machines, tasks, rep);
    return ok;
}

static void ff_finalize_reply(struct zcl_command_reply *reply,
                              const struct fleet_fanout_machine *machines,
                              const struct fleet_fanout_task *tasks,
                              const struct fleet_fanout_exec_report *rep)
{
    if (!rep || rep->all_ok) {
        reply->status = ZCL_COMMAND_STATUS_PASSED;
        reply->exit_code = ZCL_COMMAND_EXIT_OK;
        return;
    }
    const struct fleet_fanout_slice_result *f = &rep->slices[rep->first_failed_idx];
    char why[256];
    int n = snprintf(why, sizeof(why),
                     "slice '%s' failed on machine '%s' (exit_code=%d)",
                     tasks[f->task_index].name, machines[f->machine_index].id,
                     f->exit_code);
    const char *message = n >= 0 && (size_t)n < sizeof(why) ? why : "fanout slice failed";
    (void)json_push_kv_str(&reply->data, "failed_slice", tasks[f->task_index].name);
    (void)json_push_kv_str(&reply->data, "failed_machine", machines[f->machine_index].id);
    (void)json_push_kv_int(&reply->data, "failed_exit_code", f->exit_code);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_FAILED, "FANOUT_SLICE_FAILED",
                           "execute", false, true, message, "dev.fleet.fanout");
}

static bool ff_load_pool(const struct zcl_command_request *request,
                         const struct ff_req_args *args,
                         struct fleet_fanout_machine *machines,
                         struct fleet_fanout_route *routes,
                         size_t *machine_count,
                         struct zcl_command_reply *reply)
{
    const struct json_value *mj = json_get(request->input, "machines_json");
    if (mj && !args->dry_run) {
        ff_fail(reply, "MACHINES_JSON_DRY_RUN_ONLY",
                "machines_json may only be supplied with dry_run=true");
        return false;
    }
    if (!mj || mj->type == JSON_NULL) {
        /* This command may run in a fresh process, outside the node's
         * refresh loop. The snapshot's C23 check decides readiness even
         * when the toolchain fingerprint is available. */
        if (args->task_defaults.requires_c23)
            (void)mesh_status_compute_refresh_toolchain();
        zcl_fleet_fanout_discover_live_pool(machines, routes, machine_count);
        /* The first live row is local. Use the execution workspace, which
         * may be on a different volume from the node's cached sample. */
        if (args->needs_disk) {
            const char *cwd = args->exec.cwd[0] ? args->exec.cwd : zcl_native_source_root(request);
            uint64_t bytes;
            if (cwd && platform_disk_space_available(cwd, &bytes))
                machines[0].disk_free_mb = bytes / (1024u * 1024u);
        }
        return true;
    }
    if (!zcl_fleet_fanout_parse_machines_json(mj, machines, routes, machine_count)) {
        ff_fail(reply, "INVALID_MACHINES_JSON",
                "machines_json must be a JSON array of 1..32 machine objects");
        return false;
    }
    return true;
}

static void ff_execute_and_emit(const struct zcl_command_request *request,
                                struct zcl_command_reply *reply,
                                const struct ff_req_args *args,
                                const struct fleet_fanout_machine *machines,
                                const struct fleet_fanout_route *routes,
                                const struct fleet_fanout_task *tasks,
                                size_t task_count,
                                const struct fleet_fanout_plan *plan)
{
    struct fleet_fanout_exec_report *rep = NULL;
    bool incomplete = !args->dry_run && plan->unassigned_count > 0;
    if (!args->dry_run && !incomplete) {
        rep = zcl_reply_alloc(reply, sizeof(*rep), "fanout_exec_report");
        if (!rep) {
            ff_fail(reply, "OUT_OF_MEMORY", "could not allocate execution report");
            return;
        }
        (void)zcl_fleet_fanout_execute(request, machines, routes, tasks,
                                       plan, &args->exec, rep);
    }
    if (!ff_emit_reply(reply, args, machines, tasks, task_count, plan, rep)) {
        ff_fail(reply, "REPLY_BUILD_FAILED", "could not serialize fanout reply");
        return;
    }
    if (incomplete) {
        if (plan->assignment_count == 0) {
            ff_fail(reply, "NO_ELIGIBLE_MACHINE",
                    "no eligible machine available to run fanout slices");
        } else {
            ff_fail(reply, "UNASSIGNED_TASKS",
                    "one or more fanout tasks have no eligible machine");
        }
        return;
    }
    ff_finalize_reply(reply, machines, tasks, rep);
}

void zcl_native_handle_dev_fleet_fanout(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!reply) return;
    struct ff_req_args args;
    if (!request || !ff_parse_args(request->input, &args, reply)) return;
    struct fleet_fanout_machine *machines = zcl_reply_alloc(
        reply, FLEET_FANOUT_MAX_MACHINES * sizeof(*machines), "fanout_machines");
    struct fleet_fanout_route *routes = zcl_reply_alloc(
        reply, FLEET_FANOUT_MAX_MACHINES * sizeof(*routes), "fanout_routes");
    struct fleet_fanout_task *tasks = zcl_reply_alloc(
        reply, FLEET_FANOUT_MAX_TASKS * sizeof(*tasks), "fanout_tasks");
    struct fleet_fanout_plan *plan = zcl_reply_alloc(
        reply, sizeof(*plan), "fanout_plan");
    if (!machines || !routes || !tasks || !plan) {
        ff_fail(reply, "OUT_OF_MEMORY", "could not allocate fanout workspace");
        return;
    }
    size_t task_count = 0, machine_count = 0;
    const char *why = ff_parse_tasks(reply, &args, tasks, &task_count);
    if (why) {
        ff_fail(reply, "INVALID_TASKS", why);
        return;
    }
    if (fleet_fanout_tasks_conflict(tasks, task_count)) {
        ff_fail(reply, "TASK_CONFLICT", "duplicate task name or overlapping writer in fanout batch");
        return;
    }
    for (size_t i = 0; i < task_count; i++)
        args.needs_disk |= tasks[i].min_disk_free_mb != 0;
    if (!ff_load_pool(request, &args, machines, routes, &machine_count, reply))
        return;
    if (strcmp(args.exec.kind, "test") == 0)
        zcl_fleet_fanout_load_weights(reply, zcl_native_source_root(request),
                                      tasks, task_count);
    if (!fleet_fanout_plan_build(machines, machine_count, tasks, task_count,
                                 args.min_spare_pct, plan)) {
        ff_fail(reply, "PLAN_FAILED", "could not build deterministic fanout plan");
        return;
    }
    ff_execute_and_emit(request, reply, &args, machines, routes, tasks,
                        task_count, plan);
}

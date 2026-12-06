/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: `z23 app open <name>` (zcl.app_open.v1) and the launchable
 * section of `z23 app list`. Open resolves a name or alias, checks the
 * desktop session, reports a verified running copy (already_open, raised
 * only when the app declares raise support) or spawns
 * a new one and waits for its ready marker (opened); every refusal names a
 * stage with a plain message and a hint. */

#include "command/native_app_launch.h"
#include "command/app_copy_build.h"
#include "command/app_selection.h"
#include "command/app_seed.h"
#include "command/native_app_front_door.h"
#include "command/native_app_compose.h"

#include "command/native_command.h"
#include "base/log_level.h"
#include "base/safe_alloc.h"
#include "util/util.h"
#include "command/native_dev_land_remote_shared.h"
#include "json/json.h"
#include "platform/process_lock.h"
#include "platform/path_compat.h"
#include "util/log_macros.h"

#define APP_LIST_HINT_MAX (4u * APP_LAUNCH_PATH_MAX + 128u)

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *app_open_stage_name(enum app_open_stage stage)
{
    static const char *const names[] = {
        [APP_STAGE_NONE] = "none",
        [APP_STAGE_UNKNOWN_APP] = "unknown_app",
        [APP_STAGE_NOT_INSTALLED] = "not_installed",
        [APP_STAGE_NO_DESKTOP] = "no_desktop",
        [APP_STAGE_CONFIG_REFUSED] = "config_refused",
        [APP_STAGE_STATE_FAILED] = "state_failed",
        [APP_STAGE_SPAWN_FAILED] = "spawn_failed",
        [APP_STAGE_EXITED_EARLY] = "exited_early",
        [APP_STAGE_NOT_READY] = "not_ready",
        [APP_STAGE_UNSUPPORTED] = "unsupported",
    };
    return (unsigned)stage < sizeof(names) / sizeof(names[0]) ? names[stage]
                                                              : "unknown";
}

const char *app_open_status_name(enum app_open_status status)
{
    return status == APP_OPEN_OPENED         ? "opened"
           : status == APP_OPEN_ALREADY_OPEN ? "already_open"
                                             : "failed";
}

const char *app_raise_outcome_name(enum app_raise_outcome raise)
{
    static const char *const names[] = {
        [APP_RAISE_NONE] = "none",
        [APP_RAISE_DELIVERED] = "delivered",
        [APP_RAISE_UNSUPPORTED_BY_APP] = "unsupported_by_app",
        [APP_RAISE_NO_HANDLER] = "no_handler",
        [APP_RAISE_FAILED] = "failed",
    };
    return (unsigned)raise < sizeof(names) / sizeof(names[0]) ? names[raise]
                                                             : "failed";
}

/* ── running instance ─────────────────────────────────────────────────── */

static bool app_record_live(const struct app_launch_record *rec,
                            const struct app_launch_entry *entry)
{
    uint64_t start = 0;
    bool alive = app_proc_start_time(rec->pid, &start);
    bool same_executable = strcmp(rec->executable, entry->executable) == 0;
    if (rec->confined_proof)
        return alive && start == rec->start_time && same_executable;
    if (!alive || start != rec->start_time || !same_executable) return false;
    char exe[APP_LAUNCH_PATH_MAX];
    return app_proc_identity(rec->pid, exe, &start) &&
           strcmp(exe, rec->executable) == 0 && start == rec->start_time;
}

long app_launch_running_pid(const struct app_launch_env *env,
                            const struct app_launch_entry *entry,
                            const char **found_by)
{
    struct app_launch_record rec;
    *found_by = NULL;
    if (env->state_dir[0] && app_launch_record_load(env->state_dir, entry->id, &rec) &&
        app_record_live(&rec, entry)) {
        *found_by = "record";
        return rec.pid;
    }
    long pid = entry->installed ? app_proc_scan(entry->executable) : 0;
    if (pid)
        *found_by = "scan";
    return pid;
}

/* ── open ─────────────────────────────────────────────────────────────── */

static void app_fail(struct app_open_result *out, enum app_open_stage stage,
                     const char *message, const char *hint)
{
    out->status = APP_OPEN_FAILED;
    out->stage = stage;
    snprintf(out->message, sizeof(out->message), "%s", message);
    snprintf(out->hint, sizeof(out->hint), "%s", hint ? hint : "");
}

static bool app_open_admit(const struct app_launch_env *env,
                           const struct app_launch_registry *reg,
                           const char *name,
                           const struct app_launch_entry **entry,
                           struct app_open_result *out)
{
    char known[256], text[384], hint[300];
    *entry = app_launch_registry_find(reg, name);
    /* Built-in pointer rows use native command actions. A known windowed app
     * remains known headless so the desktop gate can report NO_DESKTOP. */
    if (*entry && (!app_launch_entry_is_windowed(*entry) ||
                   (!env->desktop &&
                    !strcmp((*entry)->id, "tasks") && reg->config_error[0])))
        *entry = NULL;
    if (!*entry) {
        (void)app_launch_known_names(reg, known, sizeof(known));
        snprintf(hint, sizeof(hint), "known apps: %s", known);
        if (reg->config_error[0]) {
            app_fail(out, APP_STAGE_CONFIG_REFUSED, reg->config_error, hint);
            return false;
        }
        if (!app_seed_web_app_note(name, text, sizeof(text)))
            snprintf(text, sizeof(text), "no app is named '%.64s'",
                     name ? name : "");
        app_fail(out, APP_STAGE_UNKNOWN_APP, text, hint);
        return false;
    }
#if defined(_WIN32)
    app_fail(out, APP_STAGE_UNSUPPORTED, "z23 app open is not available on "
             "Windows yet", "start the program from its own shortcut");
    return false;
#endif
    snprintf(out->id, sizeof(out->id), "%s", (*entry)->id);
    snprintf(out->executable, sizeof(out->executable), "%s",
             (*entry)->executable);
    if (!env->desktop) {
        app_fail(out, APP_STAGE_NO_DESKTOP,
                 "no desktop session on this host: DISPLAY and "
                 "WAYLAND_DISPLAY are both unset",
                 "run it from a terminal inside your desktop session");
        return false;
    }
    if (!(*entry)->installed) {
        snprintf(text, sizeof(text), "%s is not installed: %.200s does not "
                 "exist", (*entry)->id, (*entry)->executable);
        snprintf(hint, sizeof(hint), "%s%s",
                 (*entry)->builtin ? "from a source checkout, build it with " : "",
                 (*entry)->build_hint);
        app_fail(out, APP_STAGE_NOT_INSTALLED, text, hint);
        return false;
    }
    return true;
}

static void app_open_raise(const struct app_launch_entry *entry, long pid,
                           const char *found_by, struct app_open_result *out)
{
    out->status = APP_OPEN_ALREADY_OPEN;
    out->pid = pid;
    out->found_by = found_by;
    if (entry->raise_sigusr1) {
        out->raise = app_proc_raise(pid, out->raise_note,
                                    sizeof(out->raise_note));
    } else {
        out->raise = APP_RAISE_UNSUPPORTED_BY_APP;
        snprintf(out->raise_note, sizeof(out->raise_note), "%s does not "
                 "declare raise support; no signal was sent", entry->id);
    }
    snprintf(out->message, sizeof(out->message), "%s is already open as pid "
             "%ld; %s", entry->id, pid, out->raise == APP_RAISE_DELIVERED
             ? "asked it to come to the front" : out->raise_note);
}

static void app_open_spawned(const struct app_launch_env *env,
                             const struct app_launch_entry *entry,
                             const struct app_spawn_outcome *sp,
                             struct app_open_result *out)
{
    struct app_launch_record rec = {0};
    out->pid = sp->pid;
    out->ready_ms = sp->ready_ms;
    out->ready_basis = entry->ready_marker[0] ? "marker" : "alive";
    out->status = APP_OPEN_OPENED;
    snprintf(rec.id, sizeof(rec.id), "%s", entry->id);
    snprintf(rec.executable, sizeof(rec.executable), "%s", entry->executable);
    rec.pid = sp->pid;
    rec.confined_proof = sp->confined_proof;
    bool saved = app_proc_start_time(sp->pid, &rec.start_time) &&
                 app_launch_record_save(env->state_dir, &rec);
    snprintf(out->message, sizeof(out->message), "%s opened as pid %ld in "
             "%lld ms%s", entry->id, sp->pid, (long long)sp->ready_ms,
             saved ? "" : " (pid record not saved; a later open finds it by "
                          "scanning processes)");
}

static void app_open_failed_spawn(const struct app_launch_entry *entry,
                                  const struct app_spawn_outcome *sp,
                                  int timeout_ms, struct app_open_result *out)
{
    char text[1024];
    if (!sp->pid) {
        snprintf(text, sizeof(text), "could not start %.200s: %s",
                 entry->executable, strerror(sp->spawn_errno));
        app_fail(out, APP_STAGE_SPAWN_FAILED, text,
                 "check that the file is a program for this machine");
        return;
    }
    out->pid = sp->pid;
    app_proc_log_tail(out->log_path, out->log_tail, sizeof(out->log_tail));
    if (sp->exited) {
        out->exited = true;
        out->exit_code = sp->exit_code;
        out->term_signal = sp->term_signal;
        char brief[APP_LAUNCH_BRIEF_MAX + 1];
        app_proc_log_brief(out->log_path, brief, sizeof(brief));
        if (!sp->exit_code && !sp->term_signal) {
            snprintf(text, sizeof(text), "%s %s (exit code 0, signal 0); log %.400s:\n%s",
                     entry->id, app_open_exit_description(0, 0), out->log_path, brief);
            app_fail(out, APP_STAGE_EXITED_EARLY, text, "open the app again when ready");
            return;
        }
        snprintf(text, sizeof(text), "%s %s "
                 "(exit code %d, signal %d); log %.400s:\n%s", entry->id,
                 app_open_exit_description(sp->exit_code, sp->term_signal),
                 sp->exit_code, sp->term_signal, out->log_path, brief);
        app_fail(out, APP_STAGE_EXITED_EARLY, text,
                 "read log_tail: a display or GL error means the desktop "
                 "session is not reachable from here");
        return;
    }
    if (sp->spawn_errno) {
        app_fail(out, APP_STAGE_STATE_FAILED,
                 "the app started but its readiness could not be observed",
                 "inspect its window and log before retrying");
        return;
    }
    snprintf(text, sizeof(text), "%s did not report ready within %d ms; it is "
             "still running as pid %ld", entry->id, timeout_ms, sp->pid);
    app_fail(out, APP_STAGE_NOT_READY, text,
             "look for its window, read log_tail, or stop it and retry");
}

static bool app_state_paths(const struct app_launch_env *env,
                            const struct app_launch_entry *entry,
                            char *lock_path, size_t cap,
                            struct app_open_result *out)
{
    int a = snprintf(out->log_path, sizeof(out->log_path), "%s/%s.log",
                     env->state_dir, entry->id);
    int b = snprintf(lock_path, cap, "%s/%s.lock", env->state_dir, entry->id);
    if (a <= 0 || (size_t)a >= sizeof(out->log_path) || b <= 0 ||
        (size_t)b >= cap || !app_launch_state_dir_ready(env->state_dir)) {
        char text[384];
        snprintf(text, sizeof(text), "cannot prepare the app state directory "
                 "%.256s: %s", env->state_dir, strerror(errno));
        app_fail(out, APP_STAGE_STATE_FAILED, text,
                 "check that this folder belongs to you and that you can write to it, then try opening the app again");
        return false;
    }
    return true;
}

static void app_open_locked(const struct app_launch_env *env,
                            const struct app_launch_entry *entry,
                            struct app_open_result *out)
{
    struct app_launch_entry launch = *entry;
    bool tasks = strcmp(entry->id, "tasks") == 0;
    const char *found_by = NULL;
    long pid = tasks ? 0 : app_launch_running_pid(env, entry, &found_by);
    if (pid) {
        app_open_raise(entry, pid, found_by, out);
        return;
    }
    if (tasks && env->datadir[0]) {
        int n = launch.arg_count < APP_LAUNCH_ARGS_MAX ?
            snprintf(launch.args[launch.arg_count], sizeof(launch.args[0]),
                     "--datadir=%s", env->datadir) : -1;
        if (env->datadir[0] != '/' || n <= 0 ||
            (size_t)n >= sizeof(launch.args[0])) {
            app_fail(out, APP_STAGE_UNSUPPORTED,
                     "The selected Tasks profile cannot be passed safely.",
                     "use an absolute bounded app profile");
            return;
        }
        ++launch.arg_count;
    }
    struct app_spawn_outcome sp;
    struct app_launch_scope scope = {
        .state_dir = env->state_dir,
        .profile_dir = launch.allow_profile ? env->datadir : NULL,
    };
    (void)app_proc_spawn_and_wait(&launch, out->log_path, &scope,
                                  env->ready_timeout_ms, env->settle_ms, &sp);
    if (sp.pid && sp.ready && !sp.exited)
        app_open_spawned(env, &launch, &sp, out);
    else
        app_open_failed_spawn(&launch, &sp, env->ready_timeout_ms, out);
}

void app_launch_open(const struct app_launch_env *env,
                     const struct app_launch_registry *reg, const char *name,
                     struct app_open_result *out)
{
    const struct app_launch_entry *entry = NULL;
    char lock_path[APP_LAUNCH_PATH_MAX];
    struct platform_process_lock lock;
    memset(out, 0, sizeof(*out));
    if (!app_open_admit(env, reg, name, &entry, out) ||
        !app_state_paths(env, entry, lock_path, sizeof(lock_path), out))
        return;
    platform_process_lock_init(&lock);
    if (!platform_process_lock_acquire(&lock, lock_path, true)) {
        app_fail(out, APP_STAGE_STATE_FAILED, "cannot lock the app state "
                 "file", "check the app state directory permissions");
        return;
    }
    app_open_locked(env, entry, out);
    platform_process_lock_release(&lock);
    if (out->status != APP_OPEN_FAILED &&
        !zcl_dlr_file_sha256(entry->executable, out->sha256))
        out->sha256[0] = '\0';
}

/* ── replies ──────────────────────────────────────────────────────────── */

struct app_fail_class {
    enum zcl_command_status status;
    enum zcl_command_exit exit_code;
    bool retryable;
};

static struct app_fail_class app_fail_class(enum app_open_stage stage)
{
    switch (stage) {
    case APP_STAGE_UNKNOWN_APP:
        return (struct app_fail_class){ZCL_COMMAND_STATUS_FAILED,
                                       ZCL_COMMAND_EXIT_INVALID, false};
    case APP_STAGE_NOT_READY:
        return (struct app_fail_class){ZCL_COMMAND_STATUS_FAILED,
                                       ZCL_COMMAND_EXIT_TRANSIENT, true};
    case APP_STAGE_STATE_FAILED:
    case APP_STAGE_SPAWN_FAILED:
    case APP_STAGE_EXITED_EARLY:
        return (struct app_fail_class){ZCL_COMMAND_STATUS_FAILED,
                                       ZCL_COMMAND_EXIT_FAILED, false};
    default:
        return (struct app_fail_class){ZCL_COMMAND_STATUS_BLOCKED,
                                       ZCL_COMMAND_EXIT_BLOCKED, false};
    }
}

static void app_push_opt_str(struct json_value *d, const char *key,
                             const char *value)
{
    if (value && value[0])
        (void)json_push_kv_str(d, key, value);
}

static void app_render(const struct app_open_result *r,
                       struct zcl_command_reply *reply)
{
    struct json_value *d = &reply->data;
    (void)json_push_kv_str(d, "status", app_open_status_name(r->status));
    app_push_opt_str(d, "id", r->id);
    if (r->pid)
        (void)json_push_kv_int(d, "pid", r->pid);
    app_push_opt_str(d, "executable", r->executable);
    app_push_opt_str(d, "log", r->log_path);
    app_push_opt_str(d, "message", r->message);
    if (r->status == APP_OPEN_OPENED) {
        (void)json_push_kv_int(d, "ready_ms", r->ready_ms);
        (void)json_push_kv_str(d, "ready_basis", r->ready_basis);
        (void)json_push_kv_str(d, "sha256", r->sha256);
        (void)json_push_kv_str(d, "sha256_scope", "executable bytes on disk; "
                               "identity only, not a source claim");
    } else if (r->status == APP_OPEN_ALREADY_OPEN) {
        (void)json_push_kv_str(d, "raise", app_raise_outcome_name(r->raise));
        app_push_opt_str(d, "raise_note", r->raise_note);
        app_push_opt_str(d, "found_by", r->found_by);
        app_push_opt_str(d, "sha256", r->sha256);
    }
    if (r->status != APP_OPEN_FAILED)
        return;
    (void)json_push_kv_str(d, "stage", app_open_stage_name(r->stage));
    app_push_opt_str(d, "hint", r->hint);
    if (r->exited) {
        (void)json_push_kv_int(d, "exit_code", r->exit_code);
        (void)json_push_kv_int(d, "signal", r->term_signal);
    }
    app_push_opt_str(d, "log_tail", r->log_tail);
}

/* The terminal renderer quotes next-action JSON with shell single quotes. */
static void app_profile_next(const char *command, const char *key,
                             const char *value, const char *reason,
                             const char *dir, struct zcl_command_reply *reply)
{
    if (dir && dir[0] && (!platform_path_is_absolute(dir) || strchr(dir, '\''))) return;
    struct json_value next_args;
    char wire[APP_LIST_HINT_MAX];
    json_init(&next_args);
    json_set_object(&next_args);
    bool ok = json_push_kv_str(&next_args, key, value) &&
              (!dir || !dir[0] || json_push_kv_str(&next_args, "datadir", dir));
    size_t n = ok ? json_write(&next_args, wire, sizeof(wire)) : 0;
    if (n && n < sizeof(wire))
        (void)zcl_command_reply_add_next(reply, command, wire, reason);
    json_free(&next_args);
}

static void app_tasks_list_next(const char *dir, struct zcl_command_reply *reply)
{
    app_profile_next("app.tasks", "action", "list",
                     "list your tasks without a desktop", dir, reply);
}

#if !defined(_WIN32)
static void app_tasks_next(const char *name, const struct json_value *input,
                           struct zcl_command_reply *reply)
{
    if (strcmp(name, "tasks") && strcmp(name, "task") && strcmp(name, "ztasks")) return;
    const struct json_value *value = json_get(input, "datadir");
    const char *dir = value ? json_get_str(value) : NULL;
    if (value && !dir) return;
    if (zcl_native_command_datadir_is_explicit()) {
        const char *global = zcl_native_command_datadir();
        if (!global || !global[0] || (dir && strcmp(dir, global))) return;
        dir = global;
    }
    app_tasks_list_next(dir, reply);
}
#endif

static void app_missing_next(const char *datadir, struct zcl_command_reply *reply);

static void app_reply_fail(const struct app_open_result *r, const char *name,
                           const struct json_value *input,
                           struct zcl_command_reply *reply)
{
    char code[32];
    struct app_fail_class c = app_fail_class(r->stage);
    const char *stage = app_open_stage_name(r->stage);
    size_t i = 0;
    for (; stage[i] && i + 1 < sizeof(code); i++)
        code[i] = (char)(stage[i] >= 'a' && stage[i] <= 'z' ? stage[i] - 32
                                                            : stage[i]);
    code[i] = '\0';
    zcl_command_reply_fail(reply, c.status, c.exit_code, code, stage,
                           c.retryable, r->pid != 0, r->message, r->hint);
    if (r->stage == APP_STAGE_UNKNOWN_APP) {
#if !defined(_WIN32)
        app_tasks_next(name, input, reply);
#else
        (void)name;
        (void)input;
#endif
        (void)zcl_command_reply_add_next(reply, "app.list", "{}",
                                         "list the launchable apps");
    } else if (r->stage == APP_STAGE_NO_DESKTOP && !strcmp(r->id, "tasks")) {
#if !defined(_WIN32)
        app_tasks_next(name, input, reply);
#endif
        const char *input_dir = json_get_str(json_get(input, "datadir"));
        if (zcl_native_command_datadir_is_explicit()) {
            const char *global = zcl_native_command_datadir();
            if (input_dir && (!global || strcmp(input_dir, global))) return;
        }
        const char *datadir = zcl_native_command_datadir_is_explicit() ?
            zcl_native_command_datadir() :
            input_dir;
        app_missing_next(datadir, reply);
    }
}

static void app_missing_next(const char *datadir, struct zcl_command_reply *reply)
{
    if (!datadir || !datadir[0]) {
        (void)zcl_command_reply_add_next(reply, "app.list", "{}",
                                         "see apps available on this device");
        return;
    }
#if !defined(_WIN32)
    char command[APP_LIST_HINT_MAX];
    if (platform_path_is_absolute(datadir) &&
        zcl_app_hint(command, sizeof(command), datadir, "list")) {
        size_t n = strlen(command);
        if (n < sizeof(reply->error.next_action))
            memcpy(reply->error.next_action, command, n + 1);
    }
#endif
}

struct app_open_work {
    struct app_launch_env env;
    struct app_launch_registry reg;
    struct app_open_result result;
};

static bool app_open_has_selection(const struct json_value *input)
{
    static const char *const keys[] = {"copy", "version", "env_root",
        "dependency_root", "image_sha3", "record_id", "accept_execution"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i)
        if (json_get(input, keys[i])) return true;
    return false;
}

static void app_open_run(const struct zcl_command_request *request,
                         struct zcl_command_reply *reply)
{
    const char *name = json_get_str(json_get(request->input, "name"));
    char why[256];
    if (!name || !name[0]) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "MISSING_NAME",
                               "normalize", false, false,
                               "name the app to open, e.g. skycombat", "");
        return;
    }
    if (app_open_has_selection(request->input)) {
        zcl_native_handle_app_open_selected(request, reply);
        return;
    }
    if (zcl_native_app_open_kept(request, reply)) return;
    struct app_open_work *w = zcl_calloc(1, sizeof(*w), "app-open/work");
    if (!w) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "OUT_OF_MEMORY",
                               "state_failed", true, false,
                               "cannot allocate the launcher state", "");
        return;
    }
    if (!app_launch_env_from_process(&w->env, why, sizeof(why))) {
        LOG_ERROR("app-launch", "%s", why);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "STATE_FAILED",
                               "state_failed", false, false, why, "");
        free(w);
        return;
    }
    const char *datadir = zcl_native_command_datadir_is_explicit() ?
        zcl_native_command_datadir() : json_get_str(json_get(request->input, "datadir"));
    const char *selected_datadir = datadir;
    if (!datadir || !datadir[0]) datadir = zcl_native_command_datadir();
    if (datadir) {
        int n = snprintf(w->env.datadir, sizeof(w->env.datadir), "%s", datadir);
        if (n < 0 || (size_t)n >= sizeof(w->env.datadir))
            (void)snprintf(w->env.datadir, sizeof(w->env.datadir), "invalid");
    }
    app_launch_registry_load(&w->env, &w->reg);
    app_launch_open(&w->env, &w->reg, name, &w->result);
    app_render(&w->result, reply);
    if (w->result.status == APP_OPEN_FAILED)
        app_reply_fail(&w->result, name, request->input, reply);
    if (w->result.stage == APP_STAGE_NOT_INSTALLED)
        app_missing_next(selected_datadir, reply);
    free(w);
}

static void app_open_notice(struct zcl_command_reply *reply, bool present, bool name_only,
                            app_confirm_presenter presenter, void *context)
{
    bool image = strcmp(reply->error.code, "IMAGE_REFUSED") == 0;
    bool stale = name_only && strcmp(reply->error.code, "BUILD_IDENTITY_MISMATCH") == 0;
    if (!present || (!image && !stale)) return;
    struct app_confirm *view = zcl_calloc(1, sizeof(*view), "app-open-refusal");
    if (!view) return;
    zcl_present_model_init_v1(&view->model, ZCL_PRESENT_MODEL_STATUS_CARD);
    (void)snprintf(view->model.request_id, sizeof(view->model.request_id), "open-refused");
    (void)snprintf(view->model.title, sizeof(view->model.title), "Could not open this app");
    (void)snprintf(view->model.summary, sizeof(view->model.summary),
                   "%s", image ? "The saved app image could not be verified." :
                   "The saved build no longer matches this version.");
    view->model.action_count = 1;
    app_confirm_action(&view->model.actions[0], ZCL_PRESENT_ACTION_CANCEL, "close", "Close");
    char why[256];
    if (app_confirm_field(&view->model, "", "Open My Apps to review your saved version.") &&
        app_confirm_prepare(view, why, sizeof(why)))
        (void)app_confirm_show(view, presenter, context, why, sizeof(why));
    app_confirm_free(view);
    free(view);
}

void zcl_native_handle_app_open(const struct zcl_command_request *request,
                                struct zcl_command_reply *reply)
{
    bool present = zcl_native_take_gio_open_dispatch();
    app_open_run(request, reply);
    if (present)
        app_open_notice(reply, true, !app_open_has_selection(request->input), NULL, NULL);
}

#ifdef ZCL_TESTING
void zcl_test_app_open_notice(struct zcl_command_reply *reply, bool present, bool name_only,
    app_confirm_presenter presenter, void *context)
{
    app_open_notice(reply, present, name_only, presenter, context);
}
#endif

/* ── app.list launchable section ──────────────────────────────────────── */

static bool app_list_open_hint(struct json_value *item, const char *name)
{
    char command[APP_LIST_HINT_MAX];
    return zcl_app_hint(command, sizeof(command), zcl_native_command_datadir(),
                        "open %s", name) && json_push_kv_str(item, "open", command);
}

static void app_list_entry(const struct app_launch_env *env,
                           const struct app_launch_entry *e,
                           struct json_value *item)
{
    struct json_value aliases, alias;
    const char *found_by = NULL;
    json_set_object(item);
    json_init(&aliases);
    json_set_array(&aliases);
    for (unsigned a = 0; a < e->alias_count; a++) {
        json_init(&alias);
        json_set_str(&alias, e->aliases[a]);
        (void)json_push_back(&aliases, &alias);
        json_free(&alias);
    }
    (void)json_push_kv_str(item, "id", e->id);
    (void)json_push_kv(item, "aliases", &aliases);
    json_free(&aliases);
    (void)json_push_kv_str(item, "kind", "desktop");
    (void)app_list_open_hint(item, e->id);
    (void)json_push_kv_str(item, "source", e->builtin ? "builtin" : "apps.tsv");
    (void)json_push_kv_bool(item, "installed", e->installed);
    (void)json_push_kv_str(item, "raise", e->raise_sigusr1 ? "sigusr1"
                                                           : "unsupported");
    (void)json_push_kv_str(item, "path", e->executable);
    long pid = e->installed && strcmp(e->id, "tasks") != 0 ?
        app_launch_running_pid(env, e, &found_by) : 0;
    struct json_value running;
    json_init(&running);
    if (pid)
        json_set_int(&running, pid);
    else
        json_set_null(&running);
    (void)json_push_kv(item, "running_pid", &running);
    json_free(&running);
    if (!e->installed)
        (void)json_push_kv_str(item, "build_hint", e->build_hint);
}

static void app_list_config(const struct app_launch_env *env,
                            const struct app_launch_registry *reg,
                            struct json_value *data)
{
    struct json_value cfg;
    json_init(&cfg);
    json_set_object(&cfg);
    (void)json_push_kv_str(&cfg, "path", env->config_path);
    (void)json_push_kv_bool(&cfg, "present", reg->config_present);
    (void)json_push_kv_bool(&cfg, "refused", reg->config_error[0] != '\0');
    app_push_opt_str(&cfg, "error", reg->config_error);
    (void)json_push_kv(data, "launchable_config", &cfg);
    json_free(&cfg);
}

/* Discovery is not source admission. The read validates the exact kept route
 * and returns the revision required by subsequent source reads and edits. */
static bool app_list_customize_hint(struct json_value *item, const char *name)
{
    struct json_value hint, next_args; json_init(&hint); json_init(&next_args);
    json_set_object(&hint); json_set_object(&next_args);
    bool ok = json_push_kv_str(&next_args, "name", name) &&
        json_push_kv_str(&hint, "command", "app.customize") &&
        json_push_kv(&hint, "input", &next_args) &&
        json_push_kv_str(&hint, "validation", "required-on-read") &&
        json_push_kv(item, "customize", &hint);
    json_free(&next_args); json_free(&hint); return ok;
}
static bool app_list_kept_next(const struct json_value *list, struct zcl_command_reply *reply)
{
    for (size_t i = 0; i < json_size(list); ++i) {
        const struct json_value *hint = json_get(json_at(list, i), "customize");
        if (!hint) continue;
        char wire[128];
        size_t n = json_write(json_get(hint, "input"), wire, sizeof(wire));
        return n && n < sizeof(wire) && zcl_command_reply_add_next(reply,
            "app.customize", wire,
            "inspect this kept version using its exact kept: name; use the returned revision for reads and edits");
    }
    return true;
}

static bool app_list_kept(const struct app_launch_env *env, struct json_value *list)
{
    struct app_selection_routes routes;
    if (app_selection_routes_load(env->state_dir, &routes) != APP_SELECTION_OK) return false;
    for (size_t i = 0; i < routes.count; ++i) {
        struct json_value item; json_init(&item); json_set_object(&item);
        bool ok = json_push_kv_str(&item, "id", routes.names[i]) &&
            json_push_kv_str(&item, "source", "kept") &&
            json_push_kv_str(&item, "kind", "desktop") &&
            json_push_kv_str(&item, "raise", "unsupported") &&
            json_push_kv_str(&item, "validation", "required-on-open") &&
            json_push_kv_str(&item, "ready_basis", "alive") &&
            app_list_open_hint(&item, routes.names[i]) &&
            app_list_customize_hint(&item, routes.names[i]) && json_push_back(list, &item);
        json_free(&item);
        if (!ok) return false;
    }
    return true;
}

/* The headless Tasks action needs no installed desktop app. */
static void app_list_tasks_guide(struct zcl_command_reply *reply)
{
    const char *datadir = zcl_native_command_datadir_is_explicit() ?
        zcl_native_command_datadir() : NULL;
    char text[APP_LIST_HINT_MAX];
    app_tasks_list_next(datadir, reply);
#if defined(_WIN32)
    /* zcl_app_hint is POSIX-shell text; Windows callers use next JSON. */
    if (datadir && datadir[0]) return;
#endif
    if ((!datadir || !datadir[0] || platform_path_is_absolute(datadir)) &&
        zcl_app_hint(text, sizeof(text), datadir, "tasks list"))
        (void)json_push_kv_str(&reply->data, "next", text);
}

static const struct app_launch_entry *app_list_first_installed(
    const struct app_launch_env *env, const struct app_launch_registry *reg)
{
#if !defined(_WIN32)
    if (env->desktop) {
        for (unsigned i = 0; i < reg->count; i++)
            if (reg->entries[i].installed && app_launch_entry_is_windowed(&reg->entries[i]))
                return &reg->entries[i];
    }
#else
    (void)env;
    (void)reg;
#endif
    return NULL;
}


static void app_list_copy_guide(const struct app_launch_entry *entry,
                                struct zcl_command_reply *reply)
{
    if (!entry->builtin) return;
    bool installed_source = !strcmp(entry->id, "skycombat");
    app_profile_next(installed_source ? "app.adopt" : "app.copy",
                     installed_source ? "name" : "app", entry->id,
                     installed_source ? "review Make my copy, then preview and Keep" :
                                        "make your own copy of it",
                     zcl_native_command_datadir(), reply);
}

/* List only an installed windowed app as an open action. Kept-source
 * navigation is added separately after this guide. */
static void app_list_guide(const struct app_launch_env *env,
                           const struct app_launch_registry *reg,
                           struct zcl_command_reply *reply)
{
    (void)json_push_kv_str(&reply->data, "summary",
        "Open an installed app in a desktop session, or use app.tasks to list tasks in a terminal. "
        "To inspect a saved copy, use app.customize with its exact kept: ID to get its revision.");
    const struct app_launch_entry *entry = app_list_first_installed(env, reg);
    if (!entry) {
        app_list_tasks_guide(reply);
        return;
    }
    char text[APP_LIST_HINT_MAX];
    if (zcl_app_hint(text, sizeof(text), zcl_native_command_datadir(),
                     "open %s", entry->id))
        (void)json_push_kv_str(&reply->data, "next", text);
    app_profile_next("app.open", "name", entry->id,
                     "open this installed app in a desktop session",
                     zcl_native_command_datadir(), reply);
    app_list_copy_guide(entry, reply);
}

static void app_list_copy_modes(const char *datadir, struct json_value *data)
{
    struct json_value *rows = json_get_mut(data, "copies");
    for (size_t i = 0; i < json_size(rows); ++i) {
        struct json_value *row = &rows->children[i];
        const char *name = json_get_str(json_get(row, "name"));
        char dir[APP_COPY_BUILD_PATH];
        struct zcl_command_reply check;
        zcl_command_reply_init(&check, "zcl.app_list.v1");
        bool local = datadir && datadir[0] && name &&
            app_copy_build_dir(datadir, name, dir, sizeof(dir), &check);
        zcl_command_reply_free(&check);
        const char *mode = local ? zcl_app_copy_build_classify_dir(dir) : "none";
        (void)json_push_kv_str(row, "build_mode", mode);
        (void)json_push_kv_bool(row, "cross_device_portable", !strcmp(mode, "recipe"));
    }
}

static void app_list_launchable_body(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct json_value list, item;
    char why[256];
    zcl_native_handle_app_list(request, reply);
    struct app_open_work *w = zcl_calloc(1, sizeof(*w), "app-list/work");
    if (!w) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INTERNAL, "OUT_OF_MEMORY",
                               "render", true, false,
                               "There is not enough memory to list apps you can open. Close other apps and try again.", "");
        return;
    }
    if (!app_launch_env_from_process(&w->env, why, sizeof(why)))
        w->env.state_dir[0] = '\0';
    app_launch_registry_load(&w->env, &w->reg);
    json_init(&list);
    json_set_array(&list);
    for (unsigned i = 0; i < w->reg.count; i++) {
        json_init(&item);
        app_list_entry(&w->env, &w->reg.entries[i], &item);
        (void)json_push_back(&list, &item);
        json_free(&item);
    }
    if (!app_list_kept(&w->env, &list) || !json_push_kv(&reply->data, "launchable", &list)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "KEPT_LIST_REFUSED", "list", false, false,
            "kept selections are unreadable, corrupt, or exceed the bounded list", w->env.state_dir);
    }
    app_list_guide(&w->env, &w->reg, reply);
    if (reply->status == ZCL_COMMAND_STATUS_PASSED && !app_list_kept_next(&list, reply))
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "KEPT_LIST_REFUSED", "list", false, false,
            "The next step for viewing your kept app source could not be prepared. Try listing your apps again.", "");
    json_free(&list);
    app_list_config(&w->env, &w->reg, &reply->data);
    zcl_app_list_copies(zcl_native_command_datadir(), &reply->data);
    app_list_copy_modes(zcl_native_command_datadir(), &reply->data);
    free(w);
}

/* A person listing apps wants the list, not the event_log line each copy's
 * history open prints: quiet the floor for this command unless -loglevel was
 * given, then restore it. Stderr only; the reply is unchanged. */
void zcl_native_handle_app_list_launchable(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const char *asked = GetArg("-loglevel", NULL);
    const enum zcl_log_level prior = zcl_log_level_get();
    const bool quiet = (!asked || !asked[0]) && prior < ZCL_LOG_WARN;
    if (quiet) zcl_log_level_set(ZCL_LOG_WARN);
    app_list_launchable_body(request, reply);
    if (quiet) zcl_log_level_set(prior);
}

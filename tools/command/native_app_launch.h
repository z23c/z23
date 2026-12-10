/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: `z23 app open` — the native desktop launcher. A launchable app is
 * a compiled-in row (app_launch_catalog.def, executable resolved only beside
 * the running z23 binary) or a row of the operator's own
 * $XDG_CONFIG_HOME/z23/apps.tsv on POSIX or %LOCALAPPDATA%\z23\apps.tsv
 * on Windows (absolute path, fixed argv, no shell). The
 * launcher spawns it detached, waits for its ready marker, and remembers the
 * pid in an owner-private record so a second open finds the same process
 * instead of starting another copy, and raises its window with SIGUSR1 only
 * when the app's entry declares raise support.
 *
 * Every function takes an explicit app_launch_env so tests can point the
 * executable directory, config file and state directory at fixtures without
 * an environment override reaching production resolution. */

#ifndef ZCL_TOOLS_NATIVE_APP_LAUNCH_H
#define ZCL_TOOLS_NATIVE_APP_LAUNCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "command/native_app_confirm.h"

#define APP_LAUNCH_ID_MAX 32u
#define APP_LAUNCH_ALIASES_MAX 4u
#define APP_LAUNCH_ARGS_MAX 8u
#define APP_LAUNCH_ARG_MAX 256u
#define APP_LAUNCH_MARKER_MAX 128u
#define APP_LAUNCH_HINT_MAX 96u
#define APP_LAUNCH_ENTRIES_MAX 16u
#define APP_LAUNCH_PATH_MAX 1024u
#define APP_LAUNCH_TAIL_MAX 1024u
#define APP_LAUNCH_READY_TIMEOUT_MS 15000
bool app_desktop_profile_resolve(char *path, size_t cap, bool *selected, struct zcl_command_reply *reply);
#define APP_LAUNCH_SETTLE_MS 1000
/* Most environment names a received app may receive; see the scrub allowlist
 * documented with app_build_scrubbed_env. */
#define APP_LAUNCH_ENV_MAX 24u
#define APP_LAUNCH_ENV_OVERRIDES 8u

struct app_launch_env_child {
    char *entries[APP_LAUNCH_ENV_MAX + 1u];
    char values[APP_LAUNCH_ENV_OVERRIDES][APP_LAUNCH_PATH_MAX + 24u];
};

struct app_launch_scope {
    const char *state_dir;
    const char *profile_dir;
};

struct zcl_command_request;
struct zcl_command_reply;
/* Per-invocation native owner UI seam; never selected by command JSON. */
void zcl_native_app_keep_present(const struct zcl_command_request *request,
    struct zcl_command_reply *reply, app_confirm_presenter presenter, void *context);
bool zcl_native_app_open_kept(const struct zcl_command_request *request,
                               struct zcl_command_reply *reply);
void zcl_native_handle_app_open_selected(const struct zcl_command_request *request,
                                        struct zcl_command_reply *reply);

struct app_launch_entry {
    char id[APP_LAUNCH_ID_MAX + 1];
    char aliases[APP_LAUNCH_ALIASES_MAX][APP_LAUNCH_ID_MAX + 1];
    unsigned alias_count;
    char executable[APP_LAUNCH_PATH_MAX]; /* absolute; "" when unresolved */
    char args[APP_LAUNCH_ARGS_MAX][APP_LAUNCH_ARG_MAX];
    unsigned arg_count;
    char ready_marker[APP_LAUNCH_MARKER_MAX]; /* "" = alive after settle */
    char build_hint[APP_LAUNCH_HINT_MAX];
    bool raise_sigusr1; /* the app declares a SIGUSR1 bring-to-front handler */
    bool builtin;
    bool installed;
    /* Compiled-in first-party capabilities only; selected images clear both. */
    bool allow_network;
    bool allow_profile;
};
/* Fixed descriptor only; selected-open supplies and validates the exact image.
 * Never insert this descriptor in the ordinary executable-path launcher. */
bool app_launch_kept_entry(const char *name, struct app_launch_entry *out);

/* What a second open did to the running copy's window. */
enum app_raise_outcome {
    APP_RAISE_NONE,               /* not an already_open result */
    APP_RAISE_DELIVERED,          /* declared, handler present, SIGUSR1 sent */
    APP_RAISE_UNSUPPORTED_BY_APP, /* the entry declares no raise; not sent */
    APP_RAISE_NO_HANDLER,         /* declared, but this copy has no handler */
    APP_RAISE_FAILED,             /* the signal could not be checked or sent */
};

struct app_launch_env {
    char bin_dir[APP_LAUNCH_PATH_MAX];     /* "" = unknown: builtins absent */
    char config_path[APP_LAUNCH_PATH_MAX]; /* "" = no operator file */
    char state_dir[APP_LAUNCH_PATH_MAX];
    char datadir[APP_LAUNCH_PATH_MAX];     /* selected app profile */
    bool desktop;
    int ready_timeout_ms;
    int settle_ms;
};

struct app_launch_registry {
    struct app_launch_entry entries[APP_LAUNCH_ENTRIES_MAX];
    unsigned count;
    bool config_present;   /* the operator file exists */
    char config_error[256]; /* non-empty: the whole file was refused */
};
struct app_selection;
/* Open the choice displayed by a local owner UI. NULL selection binds absence;
 * neither branch re-enters name-only selection resolution. */
void zcl_native_app_open_snapshot(const struct app_launch_env *env,
    const struct app_launch_entry *entry, const struct app_selection *selection,
    struct zcl_command_reply *reply);

enum app_open_status {
    APP_OPEN_OPENED,
    APP_OPEN_ALREADY_OPEN,
    APP_OPEN_FAILED,
};

enum app_open_stage {
    APP_STAGE_NONE,
    APP_STAGE_UNKNOWN_APP,
    APP_STAGE_NOT_INSTALLED,
    APP_STAGE_NO_DESKTOP,
    APP_STAGE_CONFIG_REFUSED,
    APP_STAGE_STATE_FAILED,
    APP_STAGE_SPAWN_FAILED,
    APP_STAGE_EXITED_EARLY,
    APP_STAGE_NOT_READY,
    APP_STAGE_UNSUPPORTED,
};

struct app_open_result {
    enum app_open_status status;
    enum app_open_stage stage;
    char id[APP_LAUNCH_ID_MAX + 1];
    long pid;
    int64_t ready_ms;
    const char *ready_basis;  /* "marker" or "alive" */
    const char *found_by;     /* already_open: "record" or "scan" */
    char executable[APP_LAUNCH_PATH_MAX];
    char sha256[65];
    char log_path[APP_LAUNCH_PATH_MAX];
    enum app_raise_outcome raise;
    char raise_note[160];
    bool exited;
    int exit_code;
    int term_signal;
    char log_tail[APP_LAUNCH_TAIL_MAX];
    char message[1024];
    char hint[384];
};

/* The process's own environment: the running binary's directory, the
 * operator apps.tsv, app state directory and desktop session.
 * False (with why) when the state directory cannot be named. */
bool app_launch_env_from_process(struct app_launch_env *env, char *why,
                                 size_t why_size);
/* Test seam: while desktop >= 0 the probe above is overridden (0 = no
 * desktop, nonzero = desktop), so handler tests pin both answers on any
 * host; -1 restores the process probe. */
void app_launch_test_set_desktop(int desktop);
void app_launch_test_set_bin_dir(const char *dir);

/* Built-in rows, then the operator file. An unsafe operator file is refused
 * whole (config_error); the built-in rows are still listed. */
void app_launch_registry_load(const struct app_launch_env *env,
                              struct app_launch_registry *reg);
/* Case-sensitive id or alias match; NULL when unknown. */
const struct app_launch_entry *
app_launch_registry_find(const struct app_launch_registry *reg,
                         const char *name);
/* True when the row opens a desktop window: builtin-scoped, so operator
 * apps.tsv rows and kept descriptors are always windowed; a built-in row
 * only when it declares a raise, a ready marker or arguments. */
bool app_launch_entry_is_windowed(const struct app_launch_entry *entry);
/* A built copy's compiled-in PREVIEW run: args are the arguments after the
 * image path, with the capture slot filled by capture_path
 * (<dir>/<preview_file>). Only built-in rows carry one. */
struct app_launch_preview {
    char args[APP_LAUNCH_ARGS_MAX][APP_LAUNCH_ARG_MAX];
    unsigned arg_count;
    char capture_path[APP_LAUNCH_PATH_MAX];
};
/* False (out zeroed) when app_id has no preview row or nothing fits. */
bool app_launch_preview(const char *app_id, const char *dir,
                        struct app_launch_preview *out);
/* The same, with the capture file named by the caller (NULL keeps the row's
 * preview_file); a name with a slash is refused. */
bool app_launch_preview_as(const char *app_id, const char *dir,
                           const char *file, struct app_launch_preview *out);
/* "a, b, c" of every id; false when it does not fit. */
bool app_launch_known_names(const struct app_launch_registry *reg, char *out,
                            size_t out_size);

/* The verified running instance, or 0. Pid record first (alive, same
 * executable, same start time), then a platform scan of this user's
 * processes for the same executable. */
long app_launch_running_pid(const struct app_launch_env *env,
                            const struct app_launch_entry *entry,
                            const char **found_by);

void app_launch_open(const struct app_launch_env *env,
                     const struct app_launch_registry *reg, const char *name,
                     struct app_open_result *out);

const char *app_open_stage_name(enum app_open_stage stage);
/* A clean exit is an observation, not evidence of why the app closed. */
static inline const char *app_open_exit_description(int exit_code, int term_signal)
{
    return !exit_code && !term_signal ? "exited cleanly during the startup check" :
                                      "exited abnormally during the startup check";
}
const char *app_open_status_name(enum app_open_status status);

/* ── process layer (native_app_launch_process.c) ─────────────────────── */

/* Executable path and kernel start time of a live, non-zombie process.
 * A path the kernel marks " (deleted)" is returned without that suffix. */
bool app_proc_identity(long pid, char exe[APP_LAUNCH_PATH_MAX],
                       uint64_t *start_time);
/* Kernel start time without requiring the executable magic link, which a
 * confined process deliberately makes unreadable to later same-uid opens. */
bool app_proc_start_time(long pid, uint64_t *start_time);
/* Lowest live pid owned by this user whose executable is exe; 0 when none or
 * when the host has no process table to scan. Windows skips the caller. */
long app_proc_scan(const char *exe);
/* SIGUSR1 to an app whose entry declares raise support. On Linux the
 * process must also show a SIGUSR1 handler in /proc SigCgt, so a build
 * without the handler is never ended by the signal; other POSIX hosts rely
 * on the declaration. Never called for an app that declares no raise.
 * note says what was done or why nothing was sent. */
enum app_raise_outcome app_proc_raise(long pid, char *note, size_t note_size);
const char *app_raise_outcome_name(enum app_raise_outcome raise);

struct app_spawn_outcome {
    long pid;
    int spawn_errno;
    bool exited;
    int exit_code;
    int term_signal;
    bool ready;
    int64_t ready_ms;
    bool confined_proof;
};
/* Confined exact launch with no shell, a new session, scrubbed environment,
 * stdin from /dev/null and stdout/stderr to log_path; then wait for readiness. */
bool app_proc_spawn_and_wait(const struct app_launch_entry *entry,
                             const char *log_path,
                             const struct app_launch_scope *scope,
                             int timeout_ms, int settle_ms,
                             struct app_spawn_outcome *out);
/* Consumes prepared on every outcome. Authorization precedes prepare. A ready
 * or timed-out child stays running; an early exit is reaped. The receipt is
 * retained on timeout. No pathname fallback or resident READY protocol. */
struct resident_launch;
struct resident_receipt;
/* Keep only desktop basics from the host. HOME, temporary and XDG data paths
 * are replaced by data_dir; session bus, credential and unrelated secret
 * variables never reach the app. Returns zero when a replacement cannot fit. */
size_t app_build_scrubbed_env(struct app_launch_env_child *env,
                              const char *data_dir);
bool app_proc_resident_spawn_and_wait(const struct app_launch_entry *entry,
                                     struct resident_launch *prepared,
                                     const char *log_path,
                                     const struct app_launch_scope *scope,
                                     int timeout_ms, int settle_ms,
                                     struct resident_receipt *receipt,
                                     struct app_spawn_outcome *out,
                                     char *error, size_t error_size);
#if defined(ZCL_TESTING)
bool zcl_test_app_data_dir(const char *image_path, const char *state_dir,
                           char *out, size_t cap);
#endif
/* The last lines of a log file, at most out_size - 1 bytes. */
void app_proc_log_tail(const char *path, char *out, size_t out_size);
/* The last five lines, at most APP_LAUNCH_BRIEF_MAX bytes, for a reply. */
#define APP_LAUNCH_BRIEF_MAX 400u
void app_proc_log_brief(const char *path, char *out, size_t out_size);

/* ── pid record (native_app_launch_record.c) ─────────────────────────── */

struct app_launch_record {
    char id[APP_LAUNCH_ID_MAX + 1];
    long pid;
    uint64_t start_time;
    char executable[APP_LAUNCH_PATH_MAX];
    bool confined_proof;
};

/* Validated, flushed to a private sibling, and published atomically over
 * <state_dir>/<id>.pid. */
bool app_launch_record_save(const char *state_dir,
                            const struct app_launch_record *rec);
/* False when absent or malformed. */
bool app_launch_record_load(const char *state_dir, const char *id,
                            struct app_launch_record *rec);
/* Remove the record. An absent record is already removed. */
bool app_launch_record_remove(const char *state_dir, const char *id);
/* Create state_dir (and parents) owner-private; false with errno. */
bool app_launch_state_dir_ready(const char *state_dir);

#endif /* ZCL_TOOLS_NATIVE_APP_LAUNCH_H */

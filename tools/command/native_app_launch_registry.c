/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: the launchable-app registry behind `z23 app list` / `app open`:
 * compiled-in rows from app_launch_catalog.def, resolved only beside the
 * running binary, plus the operator's own apps.tsv, refused whole unless the
 * file and every executable it names are owner-controlled. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE /* realpath */
#endif

#include "command/native_app_launch.h"
#include "command/app_selection.h"

#include "platform/os_proc.h"
#include "util/log_macros.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include "platform/windows_path.h"
#include <aclapi.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define ZCL_APP_ARGV(...) ((const char *const[]){__VA_ARGS__ __VA_OPT__(, ) NULL})

struct app_builtin {
    const char *id;
    const char *aliases;
    const char *executable;
    const char *const *argv;
    const char *ready_marker;
    bool raise_sigusr1;
    const char *build_hint;
    const char *const *preview_argv; /* NULL-terminated; one "%s" capture slot */
    const char *preview_file;        /* capture file in a copy's directory */
    bool allow_network;
    bool allow_profile;
};

#define ZCL_APP_RAISE_UNSUPPORTED false
#define ZCL_APP_RAISE_SIGUSR1 true

static const struct app_builtin k_app_builtins[] = {
#define ZCL_APP_LAUNCH_CAPS(id_, aliases_, exe_, argv_, marker_, raise_, hint_, \
                            preview_argv_, preview_file_, network_, profile_) \
    {id_, aliases_, exe_, argv_, marker_, raise_, hint_, preview_argv_, \
     preview_file_, network_, profile_},
#define ZCL_APP_LAUNCH(id_, aliases_, exe_, argv_, marker_, raise_, hint_, \
                       preview_argv_, preview_file_) \
    ZCL_APP_LAUNCH_CAPS(id_, aliases_, exe_, argv_, marker_, raise_, hint_, \
                        preview_argv_, preview_file_, false, false)
#include "app_launch_catalog.def"
#undef ZCL_APP_LAUNCH
#undef ZCL_APP_LAUNCH_CAPS
};

#define APP_TSV_MAX_BYTES 16384u

bool app_launch_kept_entry(const char *name, struct app_launch_entry *out)
{
    if (!out || !app_selection_route_valid(name)) return false;
    memset(out, 0, sizeof(*out));
    (void)snprintf(out->id, sizeof(out->id), "%s", name);
    /* No argv, marker or signal declaration may come from the received copy. */
    return true;
}

static bool app_copy(char *dst, size_t cap, const char *src, size_t len)
{
    bool fits = len < cap;

    if (fits) {
        memcpy(dst, src, len);
        dst[len] = '\0';
    }
    return fits;
}

/* [a-z0-9-], 1..APP_LAUNCH_ID_MAX bytes, starting with a letter or digit. */
static bool app_name_valid(const char *s, size_t len)
{
    if (len == 0 || len > APP_LAUNCH_ID_MAX || s[0] == '-')
        return false;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return false;
    }
    return true;
}

#if defined(_WIN32)
/* Reject traversal, alternate streams and components changed by DOS path
 * normalization so the ordinary drive path can name the checked file. */
static bool app_win_drive_path(const char *path)
{
    char drive = path[0];
    if (!((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) ||
        path[1] != ':' || !zcl_windows_path_separator(path[2]))
        return false;
    for (const char *part = path + 3;;) {
        size_t n = strcspn(part, "\\/:");
        if (!n || part[n] == ':' || part[n - 1] == '.' || part[n - 1] == ' ')
            return false;
        if (!part[n]) return true;
        part += n + 1;
    }
}
#endif

/* ── process environment ──────────────────────────────────────────────── */

/* The directory of the running binary (platform/os_proc.h resolves it; a
 * Linux " (deleted)" suffix after an in-place upgrade is dropped). */
static bool app_self_dir(char *out, size_t cap)
{
    static const char deleted[] = " (deleted)";
    if (!os_proc_exe_path(out, cap)) {
        out[0] = '\0';
        return false;
    }
    size_t len = strlen(out), dl = sizeof(deleted) - 1;
    if (len > dl && strcmp(out + len - dl, deleted) == 0)
        out[len - dl] = '\0';
    char *slash = strrchr(out, '/');
#if defined(_WIN32)
    char *backslash = strrchr(out, '\\');
    if (backslash && (!slash || backslash > slash)) slash = backslash;
#endif
    if (!slash || slash == out)
        return false;
    *slash = '\0';
    return true;
}

#if defined(_WIN32)
static bool app_win_local_path(char *out, size_t cap, const char *leaf)
{
    wchar_t wide[APP_LAUNCH_PATH_MAX];
    char base[APP_LAUNCH_PATH_MAX];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", wide,
                                      APP_LAUNCH_PATH_MAX);
    if (!n || n >= APP_LAUNCH_PATH_MAX ||
        !platform_windows_copy_utf8(wide, base, sizeof(base)))
        return false;
    const char *sep = zcl_windows_path_separator(base[strlen(base) - 1]) ? "" : "\\";
    int length = snprintf(out, cap, "%s%sz23\\%s", base, sep, leaf);
    return length > 0 && (size_t)length < cap && app_win_drive_path(out);
}
#else
static bool app_xdg_path(char *out, size_t cap, const char *xdg_var,
                         const char *home_suffix, const char *leaf)
{
    const char *xdg = getenv(xdg_var);
    const char *home = getenv("HOME");
    int n;
    if (xdg && xdg[0] == '/')
        n = snprintf(out, cap, "%s/z23%s", xdg, leaf);
    else if (home && home[0] == '/')
        n = snprintf(out, cap, "%s/%s/z23%s", home, home_suffix, leaf);
    else
        return false;
    return n > 0 && (size_t)n < cap;
}
#endif

/* Test seam: while >= 0, the desktop probe below is overridden so handler
 * tests can pin both the headless and the desktop answer on any host (the
 * lab_test_force_confinement_failure idiom). */
static int app_launch_desktop_forced = -1;
static const char *app_launch_bin_dir_forced;

void app_launch_test_set_desktop(int desktop) { app_launch_desktop_forced = desktop; }
void app_launch_test_set_bin_dir(const char *dir) { app_launch_bin_dir_forced = dir; }

bool app_launch_env_from_process(struct app_launch_env *env, char *why,
                                 size_t why_size)
{
    memset(env, 0, sizeof(*env));
    env->ready_timeout_ms = APP_LAUNCH_READY_TIMEOUT_MS;
    env->settle_ms = APP_LAUNCH_SETTLE_MS;
    if (app_launch_bin_dir_forced)
        (void)snprintf(env->bin_dir, sizeof(env->bin_dir), "%s",
                       app_launch_bin_dir_forced);
    else if (!app_self_dir(env->bin_dir, sizeof(env->bin_dir)))
        env->bin_dir[0] = '\0';
#if defined(_WIN32)
    if (!app_win_local_path(env->config_path, sizeof(env->config_path), "apps.tsv"))
        env->config_path[0] = '\0';
    if (!app_win_local_path(env->state_dir, sizeof(env->state_dir), "apps")) {
        static const char message[] = "cannot name the app state directory under LOCALAPPDATA";
        if (why_size && !app_copy(why, why_size, message, sizeof(message) - 1))
            (void)app_copy(why, why_size, message, why_size - 1);
        return false;
    }
#else
    if (!app_xdg_path(env->config_path, sizeof(env->config_path),
                      "XDG_CONFIG_HOME", ".config", "/apps.tsv"))
        env->config_path[0] = '\0';
    if (!app_xdg_path(env->state_dir, sizeof(env->state_dir),
                      "XDG_STATE_HOME", ".local/state", "/apps")) {
        snprintf(why, why_size, "cannot name the app state directory: "
                 "HOME is unset or not absolute");
        return false;
    }
#endif
#if defined(__linux__)
    const char *x11 = getenv("DISPLAY");
    const char *wl = getenv("WAYLAND_DISPLAY");
    env->desktop = (x11 && x11[0]) || (wl && wl[0]);
#else
    env->desktop = true;
#endif
    if (app_launch_desktop_forced >= 0)
        env->desktop = app_launch_desktop_forced != 0;
    return true;
}

/* ── executable checks ────────────────────────────────────────────────── */

enum app_exe_state { APP_EXE_MISSING, APP_EXE_OK, APP_EXE_UNSAFE };

#if defined(_WIN32)
struct app_win_file {
    HANDLE handle;
    HANDLE ancestors[APP_LAUNCH_PATH_MAX / 2];
    size_t count;
};

static bool app_win_exe_suffix(const char *path)
{
    size_t n = strlen(path);
    return n >= 4 && _stricmp(path + n - 4, ".exe") == 0;
}

static bool app_win_wide_path(const char *path, wchar_t wide[APP_LAUNCH_PATH_MAX + 4])
{
    if (!app_win_drive_path(path) ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
                            wide + 4, APP_LAUNCH_PATH_MAX) <= 0)
        return false;
    memcpy(wide, L"\\\\?\\", 4 * sizeof(*wide));
    for (wchar_t *p = wide + 4; *p; p++)
        if (*p == L'/') *p = L'\\';
    return true;
}

static bool app_win_missing(DWORD error)
{
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

static DWORD app_win_check_kind(HANDLE file, bool directory, const char **why)
{
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(file, &info)) {
        *why = "cannot inspect file attributes";
        return ERROR_ACCESS_DENIED;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        *why = "has a reparse point in its path";
        return ERROR_CANT_ACCESS_FILE;
    }
    if (((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory ||
        GetFileType(file) != FILE_TYPE_DISK) {
        *why = directory ? "has a non-directory ancestor" : "is not a regular file";
        return ERROR_INVALID_NAME;
    }
    return ERROR_SUCCESS;
}

static DWORD app_win_open_part(wchar_t *path, DWORD access, bool directory,
                               HANDLE *file, const char **why)
{
    *file = CreateFileW(path, access | FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        NULL);
    if (*file == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        *why = app_win_missing(error) ? "does not exist" : "cannot open";
        return error;
    }
    return app_win_check_kind(*file, directory, why);
}

/* Keep each checked ancestor open without write/delete sharing until the
 * caller releases the file. This prevents replacement during the walk. */
static DWORD app_win_open_strict(wchar_t *path, DWORD access,
                                 struct app_win_file *file, const char **why)
{
    DWORD error;
    wchar_t *next = path + 7; /* immediately after the drive root */
    wchar_t *end = next;
    do {
        wchar_t saved = *end;
        *end = L'\0';
        HANDLE part;
        error = app_win_open_part(path, FILE_TRAVERSE, true, &part, why);
        *end = saved;
        if (part != INVALID_HANDLE_VALUE) file->ancestors[file->count++] = part;
        if (error != ERROR_SUCCESS) break;
        end = wcschr(next, L'\\');
        if (end) next = end + 1;
    } while (end);
    if (error != ERROR_SUCCESS) return error;
    return app_win_open_part(path, access | READ_CONTROL, false, &file->handle, why);
}

static DWORD app_win_open(const char *path, DWORD access, bool strict,
                          struct app_win_file *file, const char **why)
{
    wchar_t wide[APP_LAUNCH_PATH_MAX + 4];
    file->handle = INVALID_HANDLE_VALUE;
    file->count = 0;
    if (!app_win_wide_path(path, wide)) {
        *why = "requires a drive-absolute UTF-8 path without traversal";
        return ERROR_INVALID_NAME;
    }
    if (strict) return app_win_open_strict(wide, access, file, why);
    return app_win_open_part(wide, access, false, &file->handle, why);
}

static void app_win_close(struct app_win_file *file)
{
    if (file->handle != INVALID_HANDLE_VALUE) CloseHandle(file->handle);
    while (file->count) CloseHandle(file->ancestors[--file->count]);
}

static bool app_win_trusted_sid(PSID sid, PSID owner)
{
    return EqualSid(sid, owner) || IsWellKnownSid(sid, WinLocalSystemSid) ||
           IsWellKnownSid(sid, WinBuiltinAdministratorsSid);
}

static bool app_win_current_owner(PSID owner)
{
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    struct {
        TOKEN_USER user;
        BYTE sid[SECURITY_MAX_SID_SIZE];
    } info;
    DWORD size;
    bool ok = GetTokenInformation(token, TokenUser, &info, sizeof(info), &size) &&
              app_win_trusted_sid(owner, info.user.User.Sid);
    CloseHandle(token);
    return ok;
}

static PSID app_win_object_ace_sid(const ACCESS_ALLOWED_OBJECT_ACE *ace)
{
    size_t offset = offsetof(ACCESS_ALLOWED_OBJECT_ACE, ObjectType);
    if (ace->Flags & ACE_OBJECT_TYPE_PRESENT) offset += sizeof(GUID);
    if (ace->Flags & ACE_INHERITED_OBJECT_TYPE_PRESENT) offset += sizeof(GUID);
    return (BYTE *)ace + offset;
}

static bool app_win_ace_controlled(void *raw, PSID owner)
{
    const DWORD write_mask = FILE_WRITE_DATA | FILE_APPEND_DATA |
        FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES | FILE_DELETE_CHILD | DELETE |
        WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    const ACE_HEADER *header = raw;
    const ACCESS_ALLOWED_ACE *ace = raw;
    if (header->AceFlags & INHERIT_ONLY_ACE) return true;
    switch (header->AceType) {
    case ACCESS_DENIED_ACE_TYPE:
    case ACCESS_DENIED_OBJECT_ACE_TYPE:
    case ACCESS_DENIED_CALLBACK_ACE_TYPE:
    case ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE:
        return true;
    case ACCESS_ALLOWED_ACE_TYPE:
    case ACCESS_ALLOWED_CALLBACK_ACE_TYPE:
        return !(ace->Mask & write_mask) ||
               app_win_trusted_sid((PSID)&ace->SidStart, owner);
    case ACCESS_ALLOWED_OBJECT_ACE_TYPE:
    case ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE:
        return !(ace->Mask & write_mask) ||
               app_win_trusted_sid(app_win_object_ace_sid(raw), owner);
    default:
        return false;
    }
}

static bool app_win_dacl_controlled(PACL dacl, PSID owner)
{
    if (!dacl) return false;
    for (DWORD i = 0; i < dacl->AceCount; i++) {
        void *ace;
        if (!GetAce(dacl, i, &ace) || !app_win_ace_controlled(ace, owner))
            return false;
    }
    return true;
}

static bool app_win_owner_controlled(HANDLE file)
{
    PSID owner = NULL;
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    bool ok = GetSecurityInfo(file, SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, NULL, &dacl, NULL, &descriptor) == ERROR_SUCCESS &&
        owner && app_win_current_owner(owner) && app_win_dacl_controlled(dacl, owner);
    if (descriptor) LocalFree(descriptor);
    return ok;
}

static bool app_win_exe_resolve(HANDLE file, char resolved[APP_LAUNCH_PATH_MAX])
{
    wchar_t wide[APP_LAUNCH_PATH_MAX + 4];
    DWORD n = GetFinalPathNameByHandleW(file, wide, APP_LAUNCH_PATH_MAX + 4,
                                       FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    return n > 4 && n < APP_LAUNCH_PATH_MAX + 4 &&
           wcsncmp(wide, L"\\\\?\\", 4) == 0 &&
           platform_windows_copy_utf8(wide + 4, resolved, APP_LAUNCH_PATH_MAX) &&
           app_win_drive_path(resolved);
}

static enum app_exe_state app_exe_check(const char *path, bool strict,
                                        char resolved[APP_LAUNCH_PATH_MAX],
                                        const char **why)
{
    /* Windows enforces ancestor junction refusal and owner/SYSTEM/Administrators
     * ACL control for both built-in siblings and operator apps.tsv entries. */
    (void)strict;
    *why = "";
    resolved[0] = '\0';
    struct app_win_file file;
    DWORD error = app_win_open(path, FILE_EXECUTE, true, &file, why);
    if (error == ERROR_SUCCESS) {
        if (!app_win_owner_controlled(file.handle))
            *why = "is not owner-controlled";
        else if (!app_win_exe_resolve(file.handle, resolved))
            *why = "cannot resolve a canonical drive-absolute path within the size limit";
        else if (!app_win_exe_suffix(resolved))
            *why = "does not have an .exe extension";
    }
    app_win_close(&file);
    if (!**why) return APP_EXE_OK;
    resolved[0] = '\0';
    return app_win_missing(error) ? APP_EXE_MISSING : APP_EXE_UNSAFE;
}
#else
/* Resolve path to its canonical form and check it is a regular executable
 * file; strict additionally requires it to be owned by this user or root
 * and not group- or world-writable. */
static enum app_exe_state app_exe_check(const char *path, bool strict,
                                        char resolved[APP_LAUNCH_PATH_MAX],
                                        const char **why)
{
    struct stat st;
    char real[PATH_MAX];
    *why = "";
    if (!realpath(path, real) || stat(real, &st) != 0) {
        *why = "the executable does not exist";
        return errno == ENOENT || errno == ENOTDIR ? APP_EXE_MISSING
                                                    : APP_EXE_UNSAFE;
    }
    if (strlen(real) >= APP_LAUNCH_PATH_MAX) {
        *why = "the executable path is too long";
        return APP_EXE_UNSAFE;
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & S_IXUSR) == 0) {
        *why = "is not a regular executable file";
        return APP_EXE_UNSAFE;
    }
    if (strict && (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        *why = "is group- or world-writable";
        return APP_EXE_UNSAFE;
    }
    if (strict && st.st_uid != getuid() && st.st_uid != 0) {
        *why = "is owned by another user";
        return APP_EXE_UNSAFE;
    }
    memcpy(resolved, real, strlen(real) + 1);
    return APP_EXE_OK;
}
#endif

/* ── built-in rows ────────────────────────────────────────────────────── */

static bool app_split_aliases(struct app_launch_entry *e, const char *csv)
{
    const char *p = csv;
    while (p && *p) {
        size_t len = strcspn(p, ",");
        if (e->alias_count >= APP_LAUNCH_ALIASES_MAX ||
            !app_name_valid(p, len) ||
            !app_copy(e->aliases[e->alias_count], sizeof(e->aliases[0]), p,
                      len))
            return false;
        e->alias_count++;
        p += len;
        if (*p == ',')
            p++;
    }
    return true;
}

#if defined(_WIN32)
static int app_win_builtin_path(char *path, size_t cap, const char *dir,
                                const char *exe)
{
    size_t len = strlen(dir);
    const char *sep = len && zcl_windows_path_separator(dir[len - 1]) ? "" : "\\";
    return snprintf(path, cap, "%s%s%s%s", dir, sep, exe,
                    app_win_exe_suffix(exe) ? "" : ".exe");
}
#endif

static void app_builtin_load(const struct app_launch_env *env,
                             const struct app_builtin *b,
                             struct app_launch_entry *e)
{
    char path[APP_LAUNCH_PATH_MAX];
    const char *why;
    memset(e, 0, sizeof(*e));
    e->builtin = true;
    (void)app_copy(e->id, sizeof(e->id), b->id, strlen(b->id));
    if (!app_split_aliases(e, b->aliases))
        LOG_ERROR("app-launch", "built-in app %s has an invalid alias list",
                  b->id);
    for (unsigned i = 0; b->argv[i] && i < APP_LAUNCH_ARGS_MAX; i++)
        if (app_copy(e->args[i], sizeof(e->args[0]), b->argv[i],
                     strlen(b->argv[i])))
            e->arg_count = i + 1;
    (void)app_copy(e->ready_marker, sizeof(e->ready_marker), b->ready_marker,
                   strlen(b->ready_marker));
    (void)app_copy(e->build_hint, sizeof(e->build_hint), b->build_hint,
                   strlen(b->build_hint));
    e->raise_sigusr1 = b->raise_sigusr1;
    e->allow_network = b->allow_network;
    e->allow_profile = b->allow_profile;
    /* Seam for unit U9: an adopted, built personal copy will resolve here
     * and open through resident_launch, never posix_spawn by path. Today a
     * built-in resolves only beside the running binary. */
#if defined(_WIN32)
    int n = app_win_builtin_path(path, sizeof(path), env->bin_dir, b->executable);
#else
    int n = snprintf(path, sizeof(path), "%s/%s", env->bin_dir, b->executable);
#endif
    if (!env->bin_dir[0] || n <= 0 || (size_t)n >= sizeof(path)) {
        (void)app_copy(e->executable, sizeof(e->executable), b->executable,
                       strlen(b->executable));
        return;
    }
#if !defined(_WIN32)
    (void)app_copy(e->executable, sizeof(e->executable), path, (size_t)n);
#endif
    e->installed = app_exe_check(path, false, e->executable, &why) == APP_EXE_OK;
#if defined(_WIN32)
    if (!e->installed)
        (void)app_copy(e->executable, sizeof(e->executable), path, (size_t)n);
#endif
}

/* ── operator apps.tsv ────────────────────────────────────────────────── */

struct app_tsv {
    struct app_launch_registry *reg;
    unsigned line;
    char *error;
    size_t error_size;
};

static bool app_tsv_fail(struct app_tsv *t, const char *what, const char *field)
{
    snprintf(t->error, t->error_size, "apps.tsv line %u: %s%s%s", t->line,
             what, field && field[0] ? ": " : "", field ? field : "");
    return false;
}

static bool app_name_taken(const struct app_launch_registry *reg,
                           const char *name)
{
    return app_launch_registry_find(reg, name) != NULL;
}

static bool app_tsv_names(struct app_tsv *t, struct app_launch_entry *e,
                          const char *id, const char *aliases)
{
    if (!app_name_valid(id, strlen(id)))
        return app_tsv_fail(t, "Use an app name of 1-32 lowercase letters, digits, or hyphens", id);
    (void)app_copy(e->id, sizeof(e->id), id, strlen(id));
    if (strcmp(aliases, "-") != 0 && !app_split_aliases(e, aliases))
        return app_tsv_fail(t, "aliases must be - or up to 4 comma-separated "
                               "names of a-z, 0-9 and -", aliases);
    if (app_name_taken(t->reg, e->id))
        return app_tsv_fail(t, "name already used", e->id);
    for (unsigned i = 0; i < e->alias_count; i++)
        if (app_name_taken(t->reg, e->aliases[i]) ||
            strcmp(e->aliases[i], e->id) == 0)
            return app_tsv_fail(t, "name already used", e->aliases[i]);
    return true;
}

static bool app_tsv_executable(struct app_tsv *t, struct app_launch_entry *e,
                               const char *exe)
{
    const char *why;
#if defined(_WIN32)
    if (!app_win_drive_path(exe))
        return app_tsv_fail(t, "Use a drive-absolute path without traversal", exe);
#else
    if (exe[0] != '/')
        return app_tsv_fail(t, "Use an absolute path starting with / for the app executable", exe);
#endif
    if (!app_copy(e->executable, sizeof(e->executable), exe, strlen(exe)))
        return app_tsv_fail(t, "executable path is too long", "");
    switch (app_exe_check(exe, true, e->executable, &why)) {
    case APP_EXE_OK:
        e->installed = true;
        return true;
#if !defined(_WIN32)
    case APP_EXE_MISSING:
        return true;
#endif
    default:
        snprintf(t->error, t->error_size, "apps.tsv line %u: executable %s %s",
                 t->line, exe, why);
        return false;
    }
}

/* Columns 4 and 5: the ready marker ("-" = alive after the settle time) and
 * the raise declaration ("sigusr1" or "-"). */
static bool app_tsv_options(struct app_tsv *t, struct app_launch_entry *e,
                            const char *marker, const char *raise)
{
    if (strcmp(marker, "-") != 0 &&
        !app_copy(e->ready_marker, sizeof(e->ready_marker), marker,
                  strlen(marker)))
        return app_tsv_fail(t, "ready marker is too long", "");
#if defined(_WIN32)
    if (strcmp(raise, "-") != 0)
        return app_tsv_fail(t, "raise must be - on Windows", raise);
#else
    if (strcmp(raise, "sigusr1") == 0)
        e->raise_sigusr1 = true;
    else if (strcmp(raise, "-") != 0)
        return app_tsv_fail(t, "raise must be sigusr1 or -", raise);
#endif
    return true;
}

#define APP_TSV_FIXED 5u

/* id TAB aliases TAB /abs/executable TAB ready-marker TAB raise [TAB arg]... */
static bool app_tsv_row(struct app_tsv *t, char *line)
{
    char *field[APP_TSV_FIXED + APP_LAUNCH_ARGS_MAX + 1];
    unsigned n = 0;
    for (char *p = line; p && n < sizeof(field) / sizeof(field[0]);) {
        field[n++] = p;
        p = strchr(p, '\t');
        if (p)
            *p++ = '\0';
    }
    if (n < APP_TSV_FIXED)
        return app_tsv_fail(t, "need id, aliases, executable, ready marker and "
                               "raise separated by tabs", "");
    if (n > APP_TSV_FIXED + APP_LAUNCH_ARGS_MAX)
        return app_tsv_fail(t, "more than 8 arguments", "");
    if (t->reg->count >= APP_LAUNCH_ENTRIES_MAX)
        return app_tsv_fail(t, "more than 16 apps", "");
    struct app_launch_entry *e = &t->reg->entries[t->reg->count];
    memset(e, 0, sizeof(*e));
    if (!app_tsv_names(t, e, field[0], field[1]) ||
        !app_tsv_executable(t, e, field[2]) ||
        !app_tsv_options(t, e, field[3], field[4]))
        return false;
    for (unsigned i = APP_TSV_FIXED; i < n; i++)
        if (!app_copy(e->args[e->arg_count++], sizeof(e->args[0]), field[i],
                      strlen(field[i])))
            return app_tsv_fail(t, "argument is too long", "");
    (void)snprintf(e->build_hint, sizeof(e->build_hint),
                   "install it at the path apps.tsv names");
    t->reg->count++;
    return true;
}

static bool app_tsv_parse(struct app_tsv *t, char *text)
{
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        t->line++;
        size_t len = strlen(line);
        if (len && line[len - 1] == '\r')
            line[--len] = '\0';
        if (len == 0 || line[0] == '#')
            continue;
        if (!app_tsv_row(t, line))
            return false;
    }
    return true;
}

/* Owner-controlled regular file, read whole into buf. */
#if defined(_WIN32)
static const char *app_win_tsv_contents(HANDLE file, char *buf, size_t cap)
{
    LARGE_INTEGER length;
    DWORD got;
    if (!GetFileSizeEx(file, &length)) return "cannot determine the file size";
    if ((uint64_t)length.QuadPart >= cap) return "is larger than the file size limit";
    if (!ReadFile(file, buf, (DWORD)cap, &got, NULL) || got != length.QuadPart)
        return "cannot read the whole file";
    if (memchr(buf, '\0', got)) return "contains an embedded NUL";
    buf[got] = '\0';
    return NULL;
}

static bool app_tsv_read(const char *path, char *buf, size_t cap,
                         bool *present, char *why, size_t why_size)
{
    struct app_win_file file;
    const char *problem = "";
    DWORD error = app_win_open(path, FILE_READ_DATA, true, &file, &problem);
    *present = !app_win_missing(error);
    if (error == ERROR_SUCCESS)
        problem = app_win_owner_controlled(file.handle)
            ? app_win_tsv_contents(file.handle, buf, cap) : "is not owner-controlled";
    app_win_close(&file);
    if (problem && *present) {
        int n = snprintf(why, why_size, "%s: %s", problem, path);
        if (n < 0 || (size_t)n >= why_size)
            (void)app_copy(why, why_size, problem, strlen(problem));
    }
    return !problem;
}
#else
static bool app_tsv_read(const char *path, char *buf, size_t cap,
                         bool *present, char *why, size_t why_size)
{
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    *present = fd >= 0 || errno != ENOENT;
    if (fd < 0) {
        if (*present)
            snprintf(why, why_size, "%s: cannot open (%s)", path,
                     strerror(errno));
        return false;
    }
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
    if (!ok)
        snprintf(why, why_size, "%s is not a regular file", path);
    else if (st.st_uid != getuid() || (st.st_mode & (S_IWGRP | S_IWOTH))) {
        snprintf(why, why_size, "%s must be owned by you and not group- or "
                 "world-writable (chmod 600)", path);
        ok = false;
    } else if ((size_t)st.st_size >= cap) {
        snprintf(why, why_size, "%s is larger than %u bytes", path,
                 APP_TSV_MAX_BYTES);
        ok = false;
    }
    ssize_t got = ok ? read(fd, buf, cap - 1) : -1;
    if (ok && (got < 0 || got != (ssize_t)st.st_size)) {
        snprintf(why, why_size, "%s: short read", path);
        ok = false;
    }
    if (ok)
        buf[got] = '\0';
    (void)close(fd);
    return ok;
}
#endif

static void app_tsv_load(const struct app_launch_env *env,
                         struct app_launch_registry *reg)
{
#if defined(_WIN32)
    char text[APP_TSV_MAX_BYTES + 1];
#else
    static char text[APP_TSV_MAX_BYTES];
#endif
    unsigned builtin_count = reg->count;
    if (!env->config_path[0] ||
        !app_tsv_read(env->config_path, text, sizeof(text),
                      &reg->config_present, reg->config_error,
                      sizeof(reg->config_error)))
        return;
    struct app_tsv t = {.reg = reg, .error = reg->config_error,
                        .error_size = sizeof(reg->config_error)};
    if (!app_tsv_parse(&t, text)) {
        reg->count = builtin_count;
        LOG_WARN("app-launch", "refusing operator app list: %s",
                 reg->config_error);
    }
}

void app_launch_registry_load(const struct app_launch_env *env,
                              struct app_launch_registry *reg)
{
    memset(reg, 0, sizeof(*reg));
    size_t n = sizeof(k_app_builtins) / sizeof(k_app_builtins[0]);
    for (size_t i = 0; i < n && reg->count < APP_LAUNCH_ENTRIES_MAX; i++)
        app_builtin_load(env, &k_app_builtins[i], &reg->entries[reg->count++]);
    app_tsv_load(env, reg);
}

const struct app_launch_entry *
app_launch_registry_find(const struct app_launch_registry *reg,
                         const char *name)
{
    if (!name || !name[0])
        return NULL;
    for (unsigned i = 0; i < reg->count; i++) {
        const struct app_launch_entry *e = &reg->entries[i];
        if (strcmp(e->id, name) == 0)
            return e;
        for (unsigned a = 0; a < e->alias_count; a++)
            if (strcmp(e->aliases[a], name) == 0)
                return e;
    }
    return NULL;
}

/* True when the row opens a desktop window: builtin-scoped, so operator
 * apps.tsv rows and app_launch_kept_entry descriptors (builtin=false) are
 * always windowed; a built-in row only when it declares a SIGUSR1 raise,
 * a ready marker or arguments. */
bool app_launch_entry_is_windowed(const struct app_launch_entry *entry)
{
    return !entry->builtin || entry->raise_sigusr1 ||
           entry->ready_marker[0] != '\0' || entry->arg_count != 0;
}

bool app_launch_known_names(const struct app_launch_registry *reg, char *out,
                            size_t out_size)
{
    size_t at = 0;
    out[0] = '\0';
    for (unsigned i = 0; i < reg->count; i++) {
        int n = snprintf(out + at, out_size - at, "%s%s", i ? ", " : "",
                         reg->entries[i].id);
        if (n < 0 || (size_t)n >= out_size - at)
            return false;
        at += (size_t)n;
    }
    return true;
}

/* Copy one preview argument; its "%s" (at most one) becomes the capture path. */
static bool app_preview_arg(char *dst, size_t cap, const char *src,
                            const char *path)
{
    const char *slot = strstr(src, "%s");
    int n = slot ? snprintf(dst, cap, "%.*s%s%s", (int)(slot - src), src, path,
                            slot + 2)
                 : snprintf(dst, cap, "%s", src);
    return n > 0 && (size_t)n < cap;
}

/* Fill out->capture_path = <dir>/<file> and every argument of row b. */
static bool app_preview_fill(const struct app_builtin *b, const char *dir,
                             const char *file, struct app_launch_preview *out)
{
    int n = snprintf(out->capture_path, sizeof(out->capture_path), "%s/%s",
                     dir, file);
    if (n <= 0 || (size_t)n >= sizeof(out->capture_path))
        return false;
    for (unsigned a = 0; b->preview_argv[a]; a++) {
        if (a >= APP_LAUNCH_ARGS_MAX ||
            !app_preview_arg(out->args[a], sizeof(out->args[a]),
                             b->preview_argv[a], out->capture_path))
            return false;
        out->arg_count = a + 1;
    }
    return true;
}

/* The compiled-in PREVIEW argv of the built-in app `app_id`, with its "%s"
 * capture slot filled by <dir>/<preview_file>. The path comes from the
 * caller's own copy directory, never from user input. False when the app has
 * no preview row or anything does not fit. */
bool app_launch_preview(const char *app_id, const char *dir,
                        struct app_launch_preview *out)
{
    return app_launch_preview_as(app_id, dir, NULL, out);
}

/* As app_launch_preview, but the capture file is `file` (a plain name, no
 * slash) when given, so one directory can hold a capture per built image. */
bool app_launch_preview_as(const char *app_id, const char *dir,
                           const char *file, struct app_launch_preview *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    if (!app_id || !dir || !dir[0] || (file && (!file[0] || strchr(file, '/'))))
        return false;
    for (size_t i = 0; i < sizeof(k_app_builtins) / sizeof(k_app_builtins[0]);
         i++) {
        const struct app_builtin *b = &k_app_builtins[i];
        if (strcmp(b->id, app_id) != 0 || !b->preview_argv[0] ||
            !b->preview_file[0])
            continue;
        if (!app_preview_fill(b, dir, file ? file : b->preview_file, out)) {
            memset(out, 0, sizeof(*out));
            return false;
        }
        return out->arg_count > 0;
    }
    return false;
}

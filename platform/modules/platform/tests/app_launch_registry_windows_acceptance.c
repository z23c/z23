/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Exercise the launch registry with native NTFS paths and ACLs. */
#include "command/native_app_launch.h"
#include "../src/private_acl_internal.h"
#include "platform/os_proc.h"
#include "platform/windows_path.h"

#include <sddl.h>
#include <stdio.h>
#include <winioctl.h>

#define PATH_CAP APP_LAUNCH_PATH_MAX

struct fixture {
    wchar_t root[MAX_PATH];
    char dir[PATH_CAP];
    char target[PATH_CAP];
    struct app_launch_env env;
    struct platform_private_acl acl;
    PSECURITY_DESCRIPTOR public_acl;
    unsigned builtin_count;
    bool root_created;
};

static bool check(bool ok, const char *label)
{
    if (!ok) fprintf(stderr, "FAIL %s (Win32 error %lu)\n", label,
                     (unsigned long)GetLastError());
    return ok;
}

static bool join(char out[PATH_CAP], const char *dir, const char *leaf)
{
    int n = snprintf(out, PATH_CAP, "%s\\%s", dir, leaf);
    return n > 0 && (size_t)n < PATH_CAP;
}

static bool write_file(const char *path, const void *bytes, DWORD size,
                       PSECURITY_DESCRIPTOR descriptor)
{
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide)) return false;
    SECURITY_ATTRIBUTES security = {
        .nLength = sizeof(security), .lpSecurityDescriptor = descriptor
    };
    HANDLE file = CreateFileW(wide, GENERIC_WRITE, 0, &security, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = WriteFile(file, bytes, size, &written, NULL) && written == size;
    return CloseHandle(file) && ok;
}

static bool remove_path(const char *path, bool directory)
{
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide)) return false;
    if (directory ? RemoveDirectoryW(wide) : DeleteFileW(wide)) return true;
    DWORD error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

static bool make_junction(const char *path, const wchar_t *target)
{
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide) || !CreateDirectoryW(wide, NULL))
        return false;
    HANDLE file = CreateFileW(wide, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    struct {
        DWORD tag;
        USHORT length, reserved;
        USHORT substitute_offset, substitute_length, print_offset, print_length;
        WCHAR names[4 + MAX_PATH + 1];
    } data = {.tag = IO_REPARSE_TAG_MOUNT_POINT};
    size_t count = wcslen(target);
    wmemcpy(data.names, L"\\??\\", 4);
    wmemcpy(data.names + 4, target, count + 1);
    data.substitute_length = (USHORT)((4 + count) * sizeof(WCHAR));
    data.print_offset = (USHORT)(data.substitute_length + sizeof(WCHAR));
    data.length = (USHORT)(8 + data.print_offset + sizeof(WCHAR));
    DWORD transferred = 0;
    bool ok = DeviceIoControl(file, FSCTL_SET_REPARSE_POINT, &data,
        8u + data.length, NULL, 0, &transferred, NULL) != 0;
    return CloseHandle(file) && ok;
}

static bool fixture_root(struct fixture *f)
{
    wchar_t temp[MAX_PATH], normalized[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, temp);
    if (!n || n >= MAX_PATH) return false;
    n = GetLongPathNameW(temp, normalized, MAX_PATH);
    if (!n || n >= MAX_PATH) return false;
    int length = swprintf(f->root, MAX_PATH, L"%lsz23-app-reg-%lu-%llu",
        normalized, (unsigned long)GetCurrentProcessId(),
        (unsigned long long)GetTickCount64());
    return length > 0 && length < MAX_PATH &&
        platform_windows_copy_utf8(f->root, f->dir, sizeof(f->dir));
}

static bool fixture_setup(struct fixture *f)
{
    if (!fixture_root(f) || !platform_private_acl_create(&f->acl) ||
        !ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;FA;;;WD)", SDDL_REVISION_1, &f->public_acl, NULL))
        return false;
    SECURITY_ATTRIBUTES security = {
        .nLength = sizeof(security),
        .lpSecurityDescriptor = platform_private_acl_descriptor(&f->acl)
    };
    f->root_created = CreateDirectoryW(f->root, &security) != 0;
    if (!f->root_created) return false;
    memcpy(f->env.bin_dir, f->dir, strlen(f->dir) + 1);
    return join(f->env.config_path, f->dir, "apps.tsv") &&
        join(f->target, f->dir, "caf\xC3\xA9 tool.EXE") &&
        write_file(f->target, "", 0, security.lpSecurityDescriptor);
}

static bool fixture_cleanup(struct fixture *f, bool root_created)
{
    char path[PATH_CAP];
    const char *files[] = {"apps.tsv", "caf\xC3\xA9 tool.EXE",
                           "z23-skycombat.exe", "public.exe"};
    const char *links[] = {"junction.exe", "config-link"};
    bool ok = true;
    if (root_created) {
        for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++)
            ok &= join(path, f->dir, files[i]) && remove_path(path, false);
        for (size_t i = 0; i < sizeof(links) / sizeof(links[0]); i++)
            ok &= join(path, f->dir, links[i]) && remove_path(path, true);
        ok &= RemoveDirectoryW(f->root) != 0;
    }
    platform_private_acl_destroy(&f->acl);
    if (f->public_acl) LocalFree(f->public_acl);
    return ok;
}

static bool check_process_paths(const struct fixture *f)
{
    struct app_launch_env env;
    char executable[PATH_CAP], config[PATH_CAP], state[PATH_CAP], why[256];
    if (!SetEnvironmentVariableW(L"LOCALAPPDATA", f->root) ||
        !os_proc_exe_path(executable, sizeof(executable)) ||
        !join(config, f->dir, "z23\\apps.tsv") ||
        !join(state, f->dir, "z23\\apps"))
        return check(false, "prepare process path fixtures");
    char *leaf = strrchr(executable, '\\');
    if (!leaf) return check(false, "running image has a directory");
    *leaf = '\0';
    bool ok = check(app_launch_env_from_process(&env, why, sizeof(why)),
                    "load process paths from native Windows environment");
    ok &= check(!strcmp(env.bin_dir, executable), "derive the running image directory");
    ok &= check(!strcmp(env.config_path, config) && !strcmp(env.state_dir, state),
                "derive app config and state paths from LOCALAPPDATA");
    return ok;
}

static bool check_builtins(struct fixture *f)
{
    struct app_launch_registry reg;
    char sibling[PATH_CAP];
    app_launch_registry_load(&f->env, &reg);
    f->builtin_count = reg.count;
    const struct app_launch_entry *entry = app_launch_registry_find(&reg, "sky");
    bool absent = check(entry && entry->builtin && !entry->installed &&
        !reg.config_present && !reg.config_error[0], "missing sibling and apps.tsv");
    if (!join(sibling, f->dir, "z23-skycombat.exe") ||
        !write_file(sibling, "", 0, f->public_acl))
        return check(false, "create Everyone-write sibling .exe");
    app_launch_registry_load(&f->env, &reg);
    entry = app_launch_registry_find(&reg, "skycombat");
    bool public_refused = check(entry && !entry->installed,
                                "Everyone-write built-in sibling refused");
    if (!remove_path(sibling, false) ||
        !write_file(sibling, "", 0, platform_private_acl_descriptor(&f->acl)))
        return check(false, "create owner-private sibling .exe");
    app_launch_registry_load(&f->env, &reg);
    entry = app_launch_registry_find(&reg, "skycombat");
    bool installed = check(entry && entry->installed && !strcmp(entry->executable, sibling),
                           "built-in sibling .exe canonical path");
    return absent && public_refused && installed;
}

static bool check_absent_parent(const struct fixture *f)
{
    struct app_launch_env env = f->env;
    struct app_launch_registry reg;
    if (!join(env.config_path, f->dir, "not-created\\apps.tsv")) return false;
    app_launch_registry_load(&env, &reg);
    return check(reg.count == f->builtin_count && !reg.config_present &&
                 !reg.config_error[0], "missing apps.tsv parent");
}

static bool write_config(struct fixture *f, const void *bytes, DWORD size,
                         bool public)
{
    return remove_path(f->env.config_path, false) &&
        write_file(f->env.config_path, bytes, size,
            public ? f->public_acl : platform_private_acl_descriptor(&f->acl));
}

static int format_config(struct fixture *f, char *text, size_t cap,
                         const char *target, const char *raise)
{
    int n = snprintf(text, cap,
        "# launchable apps\r\nfirst\tknown\t%s\t-\t-\r\n"
        "second\tother\t%s\tready\t%s\targument with spaces\r\n",
        f->target, target, raise);
    return n > 0 && (size_t)n < cap ? n : -1;
}

static const struct app_launch_entry *find_installed(
    const struct app_launch_registry *reg, const char *id, const char *alias,
    const char *path)
{
    const struct app_launch_entry *entry = app_launch_registry_find(reg, id);
    if (!entry || !entry->installed || entry != app_launch_registry_find(reg, alias) ||
        strcmp(entry->executable, path) != 0)
        return NULL;
    return entry;
}

static bool check_valid(struct fixture *f)
{
    char forward[PATH_CAP], text[2 * PATH_CAP + 128];
    memcpy(forward, f->target, strlen(f->target) + 1);
    for (char *p = forward; *p; p++)
        if (*p == '\\') *p = '/';
    int n = format_config(f, text, sizeof(text), forward, "-");
    if (n < 0 || !write_config(f, text, (DWORD)n, false))
        return check(false, "write owner-private apps.tsv");
    struct app_launch_registry reg;
    app_launch_registry_load(&f->env, &reg);
    const struct app_launch_entry *first = find_installed(&reg, "first", "known", f->target);
    const struct app_launch_entry *second = find_installed(&reg, "second", "other", f->target);
    bool ok = check(reg.config_present && !reg.config_error[0] &&
        reg.count == f->builtin_count + 2 && first, "load backslash path by id and alias");
    ok &= check(second && second->arg_count == 1 &&
        !strcmp(second->args[0], "argument with spaces") &&
        !strcmp(second->ready_marker, "ready"), "load forward-slash Unicode path and options");
    return ok;
}

static bool check_refusal(struct fixture *f, const char *path, const char *label,
                          const char *reason)
{
    struct app_launch_env env = f->env;
    struct app_launch_registry reg;
    size_t len = strlen(path);
    if (len >= sizeof(env.config_path)) return false;
    memcpy(env.config_path, path, len + 1);
    app_launch_registry_load(&env, &reg);
    bool ok = check(reg.config_present && reg.count == f->builtin_count &&
        strstr(reg.config_error, reason) && !app_launch_registry_find(&reg, "known"),
        label);
    if (!ok) fprintf(stderr, "  registry error: %s\n", reg.config_error);
    return ok;
}

static bool check_row(struct fixture *f, const char *target, const char *raise,
                      const char *label, const char *reason)
{
    char text[2 * PATH_CAP + 128];
    int n = format_config(f, text, sizeof(text), target, raise);
    return check(n >= 0 && write_config(f, text, (DWORD)n, false), "write row fixture") &&
        check_refusal(f, f->env.config_path, label, reason);
}

static bool check_bad_paths(struct fixture *f)
{
    char parent[PATH_CAP], missing[PATH_CAP];
    if (!join(parent, f->dir, "folder\\..\\caf\xC3\xA9 tool.EXE") ||
        !join(missing, f->dir, "missing.exe")) return false;
    bool ok = check_row(f, "relative.exe", "-", "relative executable", "drive-absolute");
    ok &= check_row(f, parent, "-", "parent traversal", "drive-absolute");
    ok &= check_row(f, "\\\\server\\share\\a.exe", "-", "UNC executable", "drive-absolute");
    ok &= check_row(f, "\\\\?\\C:\\a.exe", "-", "device path", "drive-absolute");
    ok &= check_row(f, missing, "-", "missing executable", "does not exist");
    ok &= check_row(f, f->target, "sigusr1", "unsupported raise", "raise must be -");
    return ok;
}

static bool check_junctions(struct fixture *f)
{
    char link[PATH_CAP], config_link[PATH_CAP], nested[PATH_CAP];
    if (!join(link, f->dir, "junction.exe") ||
        !join(config_link, f->dir, "config-link") ||
        !join(nested, link, "caf\xC3\xA9 tool.EXE") ||
        !check(make_junction(link, f->root) && make_junction(config_link, f->root),
               "create NTFS junctions")) return false;
    bool ok = check_row(f, link, "-", "final executable junction", "reparse");
    ok &= check_row(f, nested, "-", "intermediate executable junction", "reparse");
    ok &= check_refusal(f, config_link, "final config junction", "reparse");
    if (!join(nested, config_link, "apps.tsv")) return false;
    ok &= check_refusal(f, nested, "intermediate config junction", "reparse");
    struct app_launch_env jenv = f->env;
    struct app_launch_registry jreg;
    jenv.config_path[0] = '\0';
    if (strlen(config_link) >= sizeof(jenv.bin_dir)) return false;
    memcpy(jenv.bin_dir, config_link, strlen(config_link) + 1);
    app_launch_registry_load(&jenv, &jreg);
    const struct app_launch_entry *jentry = app_launch_registry_find(&jreg, "skycombat");
    ok &= check(jentry && !jentry->installed, "intermediate built-in sibling junction refused");
    return ok;
}

static bool check_acl(struct fixture *f)
{
    char path[PATH_CAP], text[2 * PATH_CAP + 128];
    int n = format_config(f, text, sizeof(text), f->target, "-");
    if (!check(n >= 0 && write_config(f, text, (DWORD)n, true) &&
               join(path, f->dir, "public.exe") &&
               write_file(path, "", 0, f->public_acl), "create Everyone-write files"))
        return false;
    bool ok = check_refusal(f, f->env.config_path, "Everyone-write apps.tsv",
                            "owner-controlled");
    ok &= check_row(f, path, "-", "Everyone-write executable", "owner-controlled");
    return ok;
}

static bool check_bad_content(struct fixture *f)
{
    char large[16385], text[2 * PATH_CAP + 128];
    memset(large, '#', sizeof(large));
    if (!check(write_config(f, large, sizeof(large), false), "write oversized TSV"))
        return false;
    bool ok = check_refusal(f, f->env.config_path, "oversized apps.tsv", "larger than");
    int n = format_config(f, text, sizeof(text), f->target, "-");
    if (n < 0) return check(false, "format TSV with NUL");
    text[4] = '\0';
    if (!check(write_config(f, text, (DWORD)n, false), "write TSV with NUL"))
        return false;
    ok &= check_refusal(f, f->env.config_path, "NUL in apps.tsv", "NUL");
    return ok;
}

static bool check_size_limit(struct fixture *f)
{
    char text[16384];
    memset(text, '#', sizeof(text));
    if (!check(write_config(f, text, sizeof(text), false), "write 16 KiB TSV"))
        return false;
    struct app_launch_registry reg;
    app_launch_registry_load(&f->env, &reg);
    return check(reg.config_present && !reg.config_error[0] &&
                 reg.count == f->builtin_count, "accept exactly 16 KiB");
}

static bool run_cases(void)
{
    struct fixture f = {0};
    bool ready = check(fixture_setup(&f), "set up NTFS fixtures");
    bool ok = ready;
    if (ready) {
        ok &= check_process_paths(&f);
        ok &= check_builtins(&f);
        ok &= check_absent_parent(&f);
        ok &= check_valid(&f);
        ok &= check_acl(&f);
        ok &= check_junctions(&f);
        ok &= check_bad_paths(&f);
        ok &= check_bad_content(&f);
        ok &= check_size_limit(&f);
    }
    bool removed = check(fixture_cleanup(&f, f.root_created), "remove all NTFS fixtures");
    return ok && removed;
}

int main(void)
{
    DWORD before = 0, after = 0;
    HANDLE process = GetCurrentProcess();
    /* Load CRT and security subsystem state before taking the handle baseline. */
    bool warm = run_cases();
    if (!check(GetProcessHandleCount(process, &before), "initial handle count")) return 1;
    bool ok = run_cases();
    if (!check(GetProcessHandleCount(process, &after), "final handle count")) return 1;
    long delta = (long)after - (long)before;
    printf("app_launch_registry: handle delta = %ld\n", delta);
    ok &= check(delta == 0, "exact handle balance");
    if (!warm || !ok) return 1;
    puts("app_launch_registry: PASS (built-ins, TSV, ACLs, junctions, paths, size/NUL, 0 temp leftovers)");
    return 0;
}

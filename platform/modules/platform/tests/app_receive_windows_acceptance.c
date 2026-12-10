/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Check native Windows app.receive paths, private parents and commit refusal. */
#if defined(_WIN32)
#include "command/native_app_receive_command.h"
#include "config/command_catalog.h"
#include "platform/directory_compat.h"
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "platform/windows_path.h"

#include <stdio.h>
#include <winioctl.h>

static const char approved_plan[] =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static unsigned plan_calls;

static void fixture_plan(const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    ++plan_calls;
    if (json_get(request->input, "confirm") || json_get(request->input, "plan_id") ||
        json_get(request->input, "trust_publisher") || json_get(request->input, "trust_root") ||
        !json_push_kv_str(&reply->data, "plan_id", approved_plan))
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "UNEXPECTED_RECEIVE_CALL", "test", false, false,
            "Expected a read-only recheck of the approved plan.", "app.receive");
}

const struct zcl_command_registry *zcl_command_catalog(void)
{
    static const struct zcl_command_spec plan = {
        .path = "zcode.package.bundle.receive", .authority = ZCL_COMMAND_AUTH_OWNER,
        .handler = fixture_plan,
    };
    static const struct zcl_command_registry registry = {.commands = &plan, .count = 1};
    return &registry;
}

static bool make_fixture(char root[MAX_PATH])
{
    root[0] = 0;
    wchar_t home[MAX_PATH], wide[MAX_PATH];
    DWORD len = GetEnvironmentVariableW(L"USERPROFILE", home, MAX_PATH);
    if (!len || len >= MAX_PATH) return false;
    int n = swprintf(wide, MAX_PATH, L"%ls\\z23-app-receive-%lu-%llu", home,
                     (unsigned long)GetCurrentProcessId(), (unsigned long long)GetTickCount64());
    char path[MAX_PATH];
    if (n <= 0 || !platform_windows_copy_utf8(wide, path, sizeof(path)) ||
        !platform_private_directory_create(path))
        return false;
    if (platform_directory_canonical_real(path, root, MAX_PATH)) return true;
    RemoveDirectoryW(wide);
    return false;
}

static bool profile(const char *path, const char *expected, const char *error)
{
    char anchor[MAX_PATH];
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.app_receive_windows.v1");
    bool valid = app_receive_profile_validate(path, anchor, sizeof(anchor), &reply);
    bool ok = expected ? valid && !strcmp(anchor, expected) :
        !valid && !anchor[0] && !reply.error.mutated && !strcmp(reply.error.code, error);
    if (!ok) fprintf(stderr, "profile %s: %s %s\n", path, reply.error.code, reply.error.message);
    zcl_command_reply_free(&reply);
    return ok;
}

static void forward_slashes(char *path)
{
    for (char *p = path; *p; ++p)
        if (*p == '\\') *p = '/';
}

static bool missing_profile(const char *root)
{
    char path[MAX_PATH];
    int n = snprintf(path, sizeof(path), "%s\\new\\profile", root);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    bool back = profile(path, root, NULL);
    forward_slashes(path);
    bool forward = profile(path, root, NULL);
    n = snprintf(path, sizeof(path), "%s/new", root);
    return n > 0 && (size_t)n < sizeof(path) && back && forward &&
        platform_directory_probe_real(path) == PLATFORM_DIRECTORY_PROBE_MISSING;
}

static bool invalid_profiles(const char *root)
{
    static const char *const inputs[] = {
        "C:foo", "\\foo", "/foo", "\\\\host\\share\\x", "\\\\?\\C:\\x", "\\\\.\\C:\\x",
        "0:\\foo",
    };
    for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i)
        if (!profile(inputs[i], NULL, "BAD_INPUT")) return false;
    static const char *const components[] = {
        "new/../x", "new/./x", "new/has:stream/x", "new/trailing./x", "new/trailing /x",
        "new/aux.txt/x", "new/COM1 .txt/x", "new/LPT\xc2\xb2/x", "new/CONIN$/x",
        "new/unsafe?/x", "new//x", "new/x/",
    };
    for (size_t i = 0; i < sizeof(components) / sizeof(components[0]); ++i) {
        char path[MAX_PATH];
        int n = snprintf(path, sizeof(path), "%s/%s", root, components[i]);
        if (n <= 0 || (size_t)n >= sizeof(path) || !profile(path, NULL, "BAD_INPUT"))
            return false;
    }
    return true;
}

static bool make_junction(const wchar_t *path, const wchar_t *target)
{
    struct {
        DWORD tag;
        USHORT length, reserved, substitute_offset, substitute_length, print_offset, print_length;
        wchar_t names[MAX_PATH * 2 + 8];
    } data = {.tag = IO_REPARSE_TAG_MOUNT_POINT};
    size_t count = wcslen(target);
    if (count >= MAX_PATH) return false;
    wmemcpy(data.names, L"\\??\\", 4);
    wmemcpy(data.names + 4, target, count + 1);
    data.substitute_length = (USHORT)((count + 4) * sizeof(wchar_t));
    data.print_offset = data.substitute_length + sizeof(wchar_t);
    data.print_length = (USHORT)(count * sizeof(wchar_t));
    memcpy((char *)data.names + data.print_offset, target, (count + 1) * sizeof(wchar_t));
    data.length = (USHORT)(8 + data.print_offset + data.print_length + sizeof(wchar_t));
    HANDLE handle = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (handle == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, &data,
        8u + data.length, NULL, 0, &written, NULL) != 0;
    CloseHandle(handle);
    return ok;
}

static bool reparse_profiles(const char *root)
{
    char path[MAX_PATH], nested[MAX_PATH];
    wchar_t wide[32768], target[MAX_PATH];
    int n = snprintf(path, sizeof(path), "%s\\junction", root);
    int m = snprintf(nested, sizeof(nested), "%s\\junction\\missing", root);
    if (n <= 0 || (size_t)n >= sizeof(path) || m <= 0 || (size_t)m >= sizeof(nested) ||
        !platform_windows_wide_path(path, wide) ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, root, -1, target, MAX_PATH) ||
        !CreateDirectoryW(wide, NULL)) return false;
    bool ok = make_junction(wide, target) &&
        profile(path, NULL, "UNSAFE_RECEIVE_PARENT") &&
        profile(nested, NULL, "UNSAFE_RECEIVE_PARENT");
    return RemoveDirectoryW(wide) && ok;
}

static bool existing_profiles(const char *root)
{
    char slashes[MAX_PATH];
    memcpy(slashes, root, strlen(root) + 1);
    forward_slashes(slashes);
    if (slashes[0] >= 'A' && slashes[0] <= 'Z') slashes[0] += 'a' - 'A';
    bool back = profile(root, root, NULL);
    bool forward = profile(slashes, root, NULL);
    printf("app.receive Windows profile: backslash=%d forward-slash=%d\n", back, forward);
    return back && forward;
}

static bool exercise_fixture(void)
{
    char root[MAX_PATH];
    if (!make_fixture(root)) {
        fprintf(stderr, "app.receive: fixture failed (%lu)\n", (unsigned long)GetLastError());
        return false;
    }
    bool existing = existing_profiles(root);
    bool missing = missing_profile(root);
    bool invalid = invalid_profiles(root);
    bool reparse = reparse_profiles(root);
    bool clean = platform_private_directory_remove_empty(root);
    printf("app.receive Windows profile: missing/no-write=%d invalid=%d junction=%d cleanup=%d\n",
           missing, invalid, reparse, clean);
    return existing && missing && invalid && reparse && clean;
}

static bool commit_refused(const char *share, const char *datadir, const char *destination)
{
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.app_receive_windows.v1");
    plan_calls = 0;
    zcl_test_app_receive_default_commit(share, datadir, destination, approved_plan, &reply);
    bool refused = reply.status == ZCL_COMMAND_STATUS_FAILED && !reply.error.mutated &&
        !strcmp(reply.error.code, "RECEIVE_COMMIT_UNSUPPORTED") && plan_calls == 1;
    printf("app.receive Windows commit: code=%s mutated=%d plan-rechecks=%u\n",
           reply.error.code, reply.error.mutated, plan_calls);
    zcl_command_reply_free(&reply);
    return refused;
}

static bool exercise_commit(const char *root)
{
    char share[MAX_PATH], datadir[MAX_PATH], destination[MAX_PATH];
    wchar_t wide[32768];
    int s = snprintf(share, sizeof(share), "%s\\fixture.z23share", root);
    int d = snprintf(datadir, sizeof(datadir), "%s\\profile", root);
    int c = snprintf(destination, sizeof(destination), "%s\\profile\\copies\\fixture", root);
    if (s <= 0 || (size_t)s >= sizeof(share) || d <= 0 || (size_t)d >= sizeof(datadir) ||
        c <= 0 || (size_t)c >= sizeof(destination) || !platform_windows_wide_path(share, wide))
        return false;
    HANDLE file = CreateFileW(wide, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    bool ready = CloseHandle(file) &&
        platform_directory_probe_real(datadir) == PLATFORM_DIRECTORY_PROBE_MISSING;
    bool refused = ready && commit_refused(share, datadir, destination);
    bool removed = DeleteFileW(wide) != 0;
    return refused && removed;
}

static bool exercise_commit_fixture(void)
{
    char root[MAX_PATH];
    if (!make_fixture(root)) return false;
    bool refused = exercise_commit(root);
    /* Removing the empty root detects every leftover entry, including a
     * destination parent, package-store file, or trust record. */
    bool empty = platform_private_directory_remove_empty(root);
    printf("app.receive Windows commit: clean fixture=%d\n", empty);
    return refused && empty;
}

int main(void)
{
    /* Warm up Win32 security and filesystem APIs before measuring handles. */
    if (!exercise_fixture()) return 1;
    DWORD before = 0, after = 0;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before)) return 1;
    bool profiles = exercise_fixture();
    bool commit = exercise_commit_fixture();
    bool handles = GetProcessHandleCount(GetCurrentProcess(), &after) && before == after;
    printf("app.receive Windows acceptance: handles=%d (%lu -> %lu)\n",
           handles, (unsigned long)before, (unsigned long)after);
    bool ok = profiles && commit && handles;
    printf("app.receive Windows acceptance: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
#else
typedef int app_receive_windows_acceptance_not_built;
#endif

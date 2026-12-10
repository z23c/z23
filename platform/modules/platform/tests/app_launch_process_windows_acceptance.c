/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Exercise native Windows launcher identity and live process scans. */
#include "command/native_app_launch.h"
#include "platform/windows_path.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(bool passed, const char *name)
{
    if (!passed) {
        fprintf(stderr, "FAIL: %s\n", name);
        ++failures;
    }
}

static int fixture_wait(const char *event_name)
{
    HANDLE event = OpenEventA(SYNCHRONIZE, FALSE, event_name);
    if (!event)
        return 1;
    DWORD waited = WaitForSingleObject(event, 15000);
    CloseHandle(event);
    /* A signaled process can report STILL_ACTIVE as its actual exit code. */
    return waited == WAIT_OBJECT_0 ? STILL_ACTIVE : 1;
}

static bool fixture_start(const wchar_t *image, const char *event_name,
                          PROCESS_INFORMATION *child)
{
    char command[128];
    int n = snprintf(command, sizeof(command), "fixture --fixture-wait %s",
                     event_name);
    if (n < 0 || (size_t)n >= sizeof(command))
        return false;
    wchar_t wide[128];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, command, -1,
                             wide, sizeof(wide) / sizeof(wide[0])))
        return false;
    STARTUPINFOW startup = { .cb = sizeof(startup) };
    if (!CreateProcessW(image, wide, NULL, NULL, FALSE, 0, NULL, NULL,
                        &startup, child))
        return false;
    CloseHandle(child->hThread);
    return true;
}

static void check_identity(long pid, const char *expected,
                           const char *identity_case, const char *time_case)
{
    char image[APP_LAUNCH_PATH_MAX];
    uint64_t created = 0, separate = 0;
    check(app_proc_identity(pid, image, &created) && created != 0 &&
          strcmp(image, expected) == 0, identity_case);
    check(app_proc_start_time(pid, &separate) && separate != 0 &&
          separate == created, time_case);
}

static void check_absent(long pid, const char *identity_case,
                         const char *time_case)
{
    char image[APP_LAUNCH_PATH_MAX] = "sentinel";
    uint64_t created = 1;
    check(!app_proc_identity(pid, image, &created) && !image[0] && !created,
          identity_case);
    created = 1;
    check(!app_proc_start_time(pid, &created) && !created, time_case);
}

static void check_scan_paths(long pid, const char *image)
{
    char slashes[APP_LAUNCH_PATH_MAX], uppercase[APP_LAUNCH_PATH_MAX];
    size_t length = strlen(image);
    for (size_t i = 0; i <= length; ++i) {
        char c = image[i];
        slashes[i] = c == '\\' ? '/' : c;
        uppercase[i] = c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c;
    }
    check(app_proc_scan(image) == pid, "scan finds the live child");
    check(app_proc_scan(slashes) == pid, "scan accepts forward slashes");
    check(strcmp(uppercase, image) != 0 && app_proc_scan(uppercase) == pid,
          "scan accepts different path casing");
    char extended[APP_LAUNCH_PATH_MAX + 4];
    int n = snprintf(extended, sizeof(extended), "\\\\?\\%s", image);
    check(n > 0 && (size_t)n < sizeof(extended) && app_proc_scan(extended) == pid,
          "scan accepts the extended path prefix");
}

static void check_fixture_exit(HANDLE process)
{
    DWORD waited = WaitForSingleObject(process, 20000);
    DWORD code = 0;
    check(waited == WAIT_OBJECT_0 &&
          GetExitCodeProcess(process, &code) && code == STILL_ACTIVE,
          "child exited with code 259");
}

static void check_child(const wchar_t *wide, const char *image, bool exercise)
{
    char event_name[96];
    int n = snprintf(event_name, sizeof(event_name),
                     "Local\\z23-app-launch-%lu-%llu",
                     (unsigned long)GetCurrentProcessId(),
                     (unsigned long long)GetTickCount64());
    if (n < 0 || (size_t)n >= sizeof(event_name)) {
        check(false, "format the fixture event name");
        return;
    }
    HANDLE event = CreateEventA(NULL, TRUE, FALSE, event_name);
    bool unique = event && GetLastError() != ERROR_ALREADY_EXISTS;
    PROCESS_INFORMATION child = {0};
    if (!unique || !fixture_start(wide, event_name, &child)) {
        check(false, "start the fixture child");
        if (event)
            CloseHandle(event);
        return;
    }
    long pid = (long)child.dwProcessId;
    PROCESS_INFORMATION second = {0};
    if (exercise) {
        check_identity(pid, image, "live child identity", "live child start time");
        check_scan_paths(pid, image);
        bool started = fixture_start(wide, event_name, &second);
        check(started, "start a second fixture child");
        if (started) {
            long second_pid = (long)second.dwProcessId;
            long lowest = pid < second_pid ? pid : second_pid;
            check(app_proc_scan(image) == lowest, "scan chooses the lowest matching PID");
        }
    }
    check(SetEvent(event) != 0, "signal the fixture child");
    check_fixture_exit(child.hProcess);
    if (second.hProcess) {
        check_fixture_exit(second.hProcess);
        CloseHandle(second.hProcess);
    }
    if (exercise) {
        check_absent(pid, "exited child identity with open handle",
                     "exited child start time with open handle");
        check(app_proc_scan(image) == 0, "scan skips an exited child with open handle");
    }
    CloseHandle(child.hProcess);
    CloseHandle(event);
    if (exercise) {
        check_absent(pid, "exited child identity after close",
                     "exited child start time after close");
        check(app_proc_scan(image) == 0, "scan skips self and exited child");
    }
}

static void check_invalid_inputs(long pid)
{
    char image[APP_LAUNCH_PATH_MAX] = "sentinel";
    uint64_t created = 1;
    check_absent(-1, "negative PID identity", "negative PID start time");
    check_absent(0, "zero PID identity", "zero PID start time");
    check_absent(1, "PID 1 identity", "PID 1 start time");
    check(!app_proc_identity(pid, NULL, &created) && !created,
          "identity refuses a null image output");
    check(!app_proc_identity(pid, image, NULL) && !image[0],
          "identity refuses a null start time output");
    check(!app_proc_start_time(pid, NULL), "start time refuses a null output");
    check(app_proc_scan(NULL) == 0, "scan refuses a null path");
    check(app_proc_scan("") == 0, "scan refuses an empty path");
    check(app_proc_scan("fixture.exe") == 0, "scan refuses a relative path");
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--fixture-wait") == 0)
        return fixture_wait(argv[2]);

    wchar_t wide[APP_LAUNCH_PATH_MAX];
    char image[APP_LAUNCH_PATH_MAX];
    DWORD n = GetModuleFileNameW(NULL, wide, APP_LAUNCH_PATH_MAX);
    if (n < 3 || n >= APP_LAUNCH_PATH_MAX || wide[1] != L':' ||
        wide[2] != L'\\' || !platform_windows_copy_utf8(wide, image, sizeof(image))) {
        check(false, "read the fixture's drive-absolute executable path");
        return 1;
    }
    /* The first CreateProcessW call initializes process-wide Windows state. */
    check_child(wide, image, false);
    DWORD before = 0, after = 0;
    if (failures || !GetProcessHandleCount(GetCurrentProcess(), &before))
        return 1;
    long pid = (long)GetCurrentProcessId();
    check_identity(pid, image, "self identity", "self start time");
    check(app_proc_scan(image) == 0, "scan skips self");
    check_child(wide, image, true);
    check_invalid_inputs(pid);

    char missing[APP_LAUNCH_PATH_MAX];
    int written = snprintf(missing, sizeof(missing), "%c:\\z23-missing-%lu.exe",
                           image[0], (unsigned long)pid);
    check(written > 0 && (size_t)written < sizeof(missing) &&
          app_proc_scan(missing) == 0, "scan refuses a nonexistent path");
    bool counted = GetProcessHandleCount(GetCurrentProcess(), &after) != 0;
    check(counted && before == after, "no process handle leaks");
    if (counted)
        printf("Handle count before=%lu after=%lu delta=%lld\n",
               (unsigned long)before, (unsigned long)after,
               (long long)after - before);
    if (failures)
        return 1;
    puts("app_launch_process_windows_acceptance: PASS");
    return 0;
}

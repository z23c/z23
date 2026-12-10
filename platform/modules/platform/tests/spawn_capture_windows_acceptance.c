/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Exercise native Windows subprocess capture with self-launched fixtures. */
#include "platform/windows_path.h"
#include "platform/process_lifecycle.h"
#include "util/spawn.h"

#include <stdio.h>
#include <stdlib.h>

static const unsigned char payload[] = {'A', 0, 'B', 255};
static const char late_marker[] = "grandchild after direct exit";
static const char quoted[] = "space \"quote\" & trailing slash\\";
static char self[32768 * 4];
static wchar_t self_wide[32768];

static bool write_stream(DWORD stream, const void *bytes, DWORD len)
{
    DWORD written = 0;
    return WriteFile(GetStdHandle(stream), bytes, len, &written, NULL) &&
           written == len;
}

static int child_text(const char *arg)
{
    char byte;
    DWORD n = 1;
    BOOL read = ReadFile(GetStdHandle(STD_INPUT_HANDLE), &byte, 1, &n, NULL);
    return read && n == 0 && strcmp(arg, quoted) == 0 &&
        write_stream(STD_OUTPUT_HANDLE, "out", 3) &&
        write_stream(STD_ERROR_HANDLE, "err", 3) ? 0 : 21;
}

static int child_flood(void)
{
    char block[4096];
    memset(block, 'x', sizeof(block));
    for (int i = 0; i < 256; i++)
        if (!write_stream(STD_OUTPUT_HANDLE, block, sizeof(block))) return 22;
    return 0;
}

static bool child_launch(const wchar_t *mode, HANDLE parent, PROCESS_INFORMATION *child)
{
    static wchar_t line[32768];
    if (swprintf(line, sizeof(line) / sizeof(*line), L"\"%ls\" %ls %llu", self_wide,
                 mode, (unsigned long long)(uintptr_t)parent) < 0) return false;
    STARTUPINFOW startup = {
        .cb = sizeof(startup), .dwFlags = STARTF_USESTDHANDLES,
        .hStdInput = GetStdHandle(STD_INPUT_HANDLE),
        .hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE),
        .hStdError = GetStdHandle(STD_ERROR_HANDLE),
    };
    return CreateProcessW(self_wide, line, NULL, NULL, TRUE, CREATE_NO_WINDOW,
                          NULL, NULL, &startup, child) != 0;
}

static int child_tree(bool exit_early)
{
    PROCESS_INFORMATION child = {0};
    if (!child_launch(L"sleep", NULL, &child)) return 24;
    char marker[64];
    int n = snprintf(marker, sizeof(marker), "partial:%lu", (unsigned long)child.dwProcessId);
    bool alive = WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT;
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    if (!alive || n <= 0 || !write_stream(STD_OUTPUT_HANDLE, marker, (DWORD)n)) return 25;
    if (exit_early) return 0;
    Sleep(15000);
    return 26;
}

static int child_launch_marker(void)
{
    HANDLE process = GetCurrentProcess();
    HANDLE parent = NULL;
    if (!DuplicateHandle(process, process, process, &parent, SYNCHRONIZE, TRUE, 0))
        return 23;
    PROCESS_INFORMATION child = {0};
    bool launched = child_launch(L"late-marker", parent, &child);
    CloseHandle(parent);
    if (!launched) return 24;
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return 0;
}

static int child_late_marker(const char *arg)
{
    if (!arg) return 32;
    HANDLE parent = (HANDLE)(uintptr_t)strtoull(arg, NULL, 10);
    bool exited = WaitForSingleObject(parent, 5000) == WAIT_OBJECT_0;
    CloseHandle(parent);
    if (!exited) return 32;
    Sleep(80);
    return write_stream(STD_OUTPUT_HANDLE, late_marker, sizeof(late_marker) - 1) ? 0 : 32;
}

static int child_run(const char *mode, const char *arg)
{
    if (strcmp(mode, "text") == 0 && arg) return child_text(arg);
    if (strcmp(mode, "flood") == 0) return child_flood();
    if (strcmp(mode, "binary") == 0)
        return write_stream(STD_OUTPUT_HANDLE, payload, sizeof(payload)) &&
            write_stream(STD_ERROR_HANDLE, "e", 1) ? 0 : 27;
    if (strcmp(mode, "exit") == 0) return 37;
    if (strcmp(mode, "tree") == 0) return child_tree(false);
    if (strcmp(mode, "orphan-tree") == 0) return child_tree(true);
    if (strcmp(mode, "orphan-marker") == 0) return child_launch_marker();
    if (strcmp(mode, "late-marker") == 0) return child_late_marker(arg);
    if (strcmp(mode, "sleep") == 0) { Sleep(15000); return 28; }
    if (strcmp(mode, "eof") == 0) {
        CloseHandle(GetStdHandle(STD_OUTPUT_HANDLE));
        Sleep(15000);
        return 29;
    }
    return 30;
}

static bool binary_ok(const struct zcl_spawn_binary_observation *o, size_t len)
{
    return o->output_len == len && o->eof && o->exit_observed &&
           o->exit_code == 0 && !o->timed_out;
}

static bool delayed_grandchild(void)
{
    const char *argv[] = {self, "orphan-marker", NULL};
    unsigned char buf[sizeof(late_marker) - 1] = {0};
    struct zcl_spawn_binary_observation o;
    DWORD before, after;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before)) return false;
    struct zcl_result r = zcl_spawn_capture_binary(argv, buf, sizeof(buf), 5000, &o);
    return GetProcessHandleCount(GetCurrentProcess(), &after) && before == after &&
        r.ok && binary_ok(&o, sizeof(buf)) && !o.overflow &&
        memcmp(buf, late_marker, sizeof(buf)) == 0;
}

static bool exact_binary(void)
{
    const char *argv[] = {self, "binary", NULL};
    unsigned char buf[sizeof(payload) + 2] = {0};
    struct zcl_spawn_binary_observation o;
    buf[sizeof(payload)] = 42;
    struct zcl_result r = zcl_spawn_capture_binary(argv, buf, sizeof(payload), 5000, &o);
    return r.ok && binary_ok(&o, sizeof(payload)) && !o.overflow &&
        memcmp(buf, payload, sizeof(payload)) == 0 && buf[sizeof(payload)] == 42;
}

static bool binary_timeout_after_eof(void)
{
    const char *argv[] = {self, "eof", NULL};
    unsigned char buf[1] = {42};
    struct zcl_spawn_binary_observation o;
    struct zcl_result r = zcl_spawn_capture_binary(argv, buf, sizeof(buf), 1500, &o);
    return !r.ok && o.timed_out && o.eof && o.exit_observed && o.exit_code > 0 &&
        !o.overflow && o.output_len == 0 && buf[0] == 42;
}

static bool merged_binary(void)
{
    const char *argv[] = {self, "binary", NULL};
    unsigned char buf[sizeof(payload) + 1] = {0};
    struct zcl_spawn_binary_observation o;
    struct zcl_result r = zcl_spawn_capture_binary_merged(argv, buf, sizeof(buf), 5000, &o);
    return r.ok && binary_ok(&o, sizeof(buf)) && !o.overflow &&
        memcmp(buf, payload, sizeof(payload)) == 0 && buf[sizeof(payload)] == 'e';
}

static bool binary_overflow(void)
{
    const char *argv[] = {self, "binary", NULL};
    unsigned char buf[sizeof(payload)] = {0};
    struct zcl_spawn_binary_observation o;
    struct zcl_result r = zcl_spawn_capture_binary(argv, buf, 2, 5000, &o);
    return !r.ok && binary_ok(&o, 2) && o.overflow &&
        memcmp(buf, payload, 2) == 0 && buf[2] == 0;
}

static bool descendant_stopped(const char *marker)
{
    if (strncmp(marker, "partial:", 8) != 0) return false;
    char *end = NULL;
    DWORD pid = strtoul(marker + 8, &end, 10);
    if (!pid || *end) return false;
    HANDLE child = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!child) return GetLastError() == ERROR_INVALID_PARAMETER;
    bool stopped = WaitForSingleObject(child, 2000) == WAIT_OBJECT_0;
    CloseHandle(child);
    return stopped;
}

static bool timeout_tree(bool exit_early)
{
    const char *argv[] = {self, exit_early ? "orphan-tree" : "tree", NULL};
    char buf[128];
    bool timed_out = false;
    int status = zcl_spawn_capture_observed(argv, buf, sizeof(buf), 1500, &timed_out);
    return (exit_early ? status == 0 : status > 0) && timed_out && descendant_stopped(buf);
}

static bool should_cancel(void *ctx)
{
    return GetTickCount64() - *(const ULONGLONG *)ctx >= 100;
}

static bool cancellation(void)
{
    const char *argv[] = {self, "eof", NULL};
    char buf[2];
    bool cancelled = false;
    ULONGLONG start = GetTickCount64();
    int status = zcl_spawn_capture_cancelable(argv, buf, sizeof(buf), 5000,
                                              should_cancel, &start, &cancelled);
    return status > 0 && cancelled && buf[0] == '\0';
}

static bool image_refused(const char *image)
{
    char buf[2] = {'x'};
    const char *argv[] = {image, NULL};
    return zcl_spawn_capture(argv, buf, sizeof(buf), 5000) == -1 && !buf[0];
}

static bool refusal_handles_balanced(const char *image)
{
    DWORD before = 0, after = 0;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before)) return false;
    for (int i = 0; i < 8; i++)
        if (!image_refused(image)) return false;
    if (!GetProcessHandleCount(GetCurrentProcess(), &after)) return false;
    if (before != after) fprintf(stderr, "handle count: %lu -> %lu\n",
                                (unsigned long)before, (unsigned long)after);
    return before == after;
}

static bool capture_start_refused(const char *image, bool omit_stdout, bool merge)
{
    const char *argv[] = {image, NULL};
    const struct platform_process_options options = {.argv = argv, .image = image};
    struct platform_process process = {1, 2, 3};
    uintptr_t output = 4, error = 5;
    DWORD before, after;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before)) return false;
    bool started = platform_process_start_windows_capture(
        &process, &options, omit_stdout ? NULL : &output, &error, merge);
    if (started) {
        platform_process_close(&process);
        if (!omit_stdout) CloseHandle((HANDLE)output);
        if (error) CloseHandle((HANDLE)error);
        return false;
    }
    return GetProcessHandleCount(GetCurrentProcess(), &after) && before == after &&
        process.native == UINTPTR_MAX && process.containment == UINTPTR_MAX &&
        process.pid == 0 && output == (omit_stdout ? 4u : 0u) && error == 0;
}

static bool invalid_image(void)
{
    wchar_t dir[MAX_PATH], temp[MAX_PATH];
    DWORD len = GetTempPathW(MAX_PATH, dir);
    if (!len || len >= MAX_PATH || !GetTempFileNameW(dir, L"z23", 0, temp))
        return false;
    char image[MAX_PATH * 4];
    /* The first bad image initializes process-wide Win32 launch state. */
    bool refused = platform_windows_copy_utf8(temp, image, sizeof(image)) &&
        image_refused(image) && refusal_handles_balanced(image) &&
        capture_start_refused(image, false, false);
    return DeleteFileW(temp) && refused;
}

static bool missing_image(void)
{
    return refusal_handles_balanced(".\\z23-nonexistent-spawn-acceptance.exe") &&
        invalid_image();
}

static bool path_lookup(void)
{
    wchar_t *name = wcsrchr(self_wide, L'\\');
    const char *basename = strrchr(self, '\\');
    if (!name || !basename) return false;
    *name = 0;
    bool configured = SetEnvironmentVariableW(L"PATH", self_wide) != 0;
    *name = L'\\';
    const char *argv[] = {basename + 1, "exit", NULL};
    char buf[1];
    return configured && zcl_spawn_capture(argv, buf, sizeof(buf), 0) == 37 && buf[0] == 0;
}

static unsigned failures;

static void report(const char *name, bool ok)
{
    printf("%s: %s\n", name, ok ? "PASS" : "FAIL");
    failures += !ok;
}

static void check_text(void)
{
    const char *argv[] = {self, "text", quoted, NULL};
    char buf[16];
    int status = zcl_spawn_capture(argv, buf, sizeof(buf), 5000);
    report("stdout / NUL stdin / argv quoting", status == 0 && strcmp(buf, "out") == 0);
    status = zcl_spawn_capture_merged_observed(argv, buf, sizeof(buf), 5000, NULL);
    report("merged stdout and stderr", status == 0 && strcmp(buf, "outerr") == 0);
    argv[1] = "exit";
    report("exit status", zcl_spawn_capture(argv, buf, sizeof(buf), 5000) == 37);
    argv[1] = "flood";
    status = zcl_spawn_capture(argv, buf, 5, 5000);
    report("truncation and drain", status == 0 && strcmp(buf, "xxxx") == 0);
}

int main(int argc, char **argv)
{
    DWORD n = GetModuleFileNameW(NULL, self_wide, sizeof(self_wide) / sizeof(*self_wide));
    if (!n || n >= sizeof(self_wide) / sizeof(*self_wide) ||
        !platform_windows_copy_utf8(self_wide, self, sizeof(self))) return 31;
    if (argc > 1) return child_run(argv[1], argc > 2 ? argv[2] : NULL);
    check_text();
    report("exact binary", exact_binary());
    report("merged exact binary", merged_binary());
    report("binary overflow", binary_overflow());
    report("complete grandchild marker after direct child exits", delayed_grandchild());
    report("binary deadline after stdout EOF", binary_timeout_after_eof());
    report("timeout / partial output / descendant cleanup", timeout_tree(false));
    report("deadline after direct child exits kills descendant", timeout_tree(true));
    report("cancellation", cancellation());
    report("missing or invalid executable and handle balance", missing_image());
    report("capture start initializes outputs on invalid arguments",
           capture_start_refused(self, true, false) && capture_start_refused(self, false, true));
    report("PATH lookup without a deadline", path_lookup());
    printf("spawn_capture Windows acceptance: %u failure(s)\n", failures);
    return failures != 0;
}

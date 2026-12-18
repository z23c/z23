/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Exercise native Windows subprocess capture with self-launched fixtures. */
#include "platform/windows_path.h"
#include "platform/process_lifecycle.h"
#include "../../util/src/spawn_binary_internal.h"

#include <stdio.h>
#include <stdlib.h>

static const unsigned char payload[] = {'A', 0, 'B', 255};
static const char late_marker[] = "grandchild after direct exit";
static const char tree_stderr[] = ":tree-stderr";
static const char quoted[] = "space \"quote\" & trailing slash\\";
static char self[32768 * 4];
static wchar_t self_wide[32768];
enum { ACCOUNT_MEMORY = 32 * 1024 * 1024, ACCOUNT_IO = 4096, ACCOUNT_CPU_US = 120000 };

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

static int child_tree(bool exit_early, bool binary)
{
    PROCESS_INFORMATION child = {0};
    if (!child_launch(L"sleep", NULL, &child)) return 24;
    char marker[64];
    int n = snprintf(marker, sizeof(marker), "partial:%010lu", (unsigned long)child.dwProcessId);
    bool alive = WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT;
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    if (!alive || n <= 0 || !write_stream(STD_OUTPUT_HANDLE, marker, (DWORD)n) ||
        !write_stream(STD_ERROR_HANDLE, tree_stderr, sizeof(tree_stderr) - 1)) return 25;
    if (binary && !write_stream(STD_ERROR_HANDLE, payload, sizeof(payload))) return 25;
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

static uint64_t process_cpu_us(HANDLE process)
{
    FILETIME created, exited, kernel, user;
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return 0;
    ULARGE_INTEGER kernel_ticks = {.LowPart = kernel.dwLowDateTime, .HighPart = kernel.dwHighDateTime};
    ULARGE_INTEGER user_ticks = {.LowPart = user.dwLowDateTime, .HighPart = user.dwHighDateTime};
    return (kernel_ticks.QuadPart + user_ticks.QuadPart) / 10;
}

static bool account_io(void)
{
    HANDLE image = CreateFileW(self_wide, GENERIC_READ, FILE_SHARE_READ, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (image == INVALID_HANDLE_VALUE) return false;
    char block[ACCOUNT_IO];
    DWORD received = 0;
    bool read = ReadFile(image, block, sizeof(block), &received, NULL) &&
        received == sizeof(block);
    CloseHandle(image);
    memset(block, 'w', sizeof(block));
    return read && write_stream(STD_OUTPUT_HANDLE, block, sizeof(block));
}

static int child_account_work(void)
{
    volatile unsigned char *memory = VirtualAlloc(
        NULL, ACCOUNT_MEMORY, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!memory) return 33;
    ULONGLONG began = GetTickCount64();
    uint64_t cpu = 0;
    do {
        for (size_t i = 0; i < ACCOUNT_MEMORY; i += 4096)
            memory[i] = (unsigned char)(memory[i] + 1);
        cpu = process_cpu_us(GetCurrentProcess());
    } while (cpu < ACCOUNT_CPU_US && GetTickCount64() - began < 4000);
    bool io = account_io();
    bool released = VirtualFree((void *)memory, 0, MEM_RELEASE) != 0;
    return cpu >= ACCOUNT_CPU_US && io && released ? 0 : 34;
}

static int child_account_tree(void)
{
    PROCESS_INFORMATION child = {0};
    if (!child_launch(L"account-work", NULL, &child)) return 35;
    CloseHandle(child.hThread);
    DWORD code = 0;
    bool finished = WaitForSingleObject(child.hProcess, 5000) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child.hProcess, &code) && code == 0;
    uint64_t grandchild_us = process_cpu_us(child.hProcess);
    CloseHandle(child.hProcess);
    uint64_t root_us = process_cpu_us(GetCurrentProcess());
    return finished && printf("%llu %llu", (unsigned long long)root_us,
                              (unsigned long long)grandchild_us) > 0 ? 0 : 36;
}

static int child_run(const char *mode, const char *arg)
{
    if (strcmp(mode, "text") == 0 && arg) return child_text(arg);
    if (strcmp(mode, "flood") == 0) return child_flood();
    if (strcmp(mode, "binary") == 0)
        return write_stream(STD_OUTPUT_HANDLE, payload, sizeof(payload)) &&
            write_stream(STD_ERROR_HANDLE, "e", 1) ? 0 : 27;
    if (strcmp(mode, "exit") == 0) return 37;
    if (strcmp(mode, "tree") == 0) return child_tree(false, false);
    if (strcmp(mode, "orphan-tree") == 0) return child_tree(true, false);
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

/* A real nonzero exit is still a qualified observation, unlike a failure
 * to finish the capture itself. Neither is a successful command. */
static bool binary_nonzero_exit(void)
{
    const char *argv[] = {self, "exit", NULL};
    unsigned char buf[1] = {42};
    struct zcl_spawn_binary_observation o;
    struct zcl_result r = zcl_spawn_capture_binary(argv, buf, sizeof(buf), 5000, &o);
    return !r.ok && o.eof && o.exit_observed && o.exit_code == 37 &&
        !o.timed_out && !o.overflow && o.output_len == 0 && buf[0] == 42;
}

#if defined(ZCL_TESTING) && defined(ZCL_SPAWN_ACCEPTANCE_FAIL_JOB_CLOSE)
/* Link with -Wl,--wrap=platform_process_close_windows_job. Only report
 * failure after real cleanup succeeds. Never suppress a Job close. */
static bool fail_close, close_injected;
bool __real_platform_process_close_windows_job(struct platform_process *, uint32_t,
                                              struct platform_process_job_accounting *);
bool __wrap_platform_process_close_windows_job(struct platform_process *process,
    uint32_t exit_code, struct platform_process_job_accounting *accounting)
{
    bool ok = __real_platform_process_close_windows_job(process, exit_code, accounting);
    if (!ok || !fail_close)
        return ok;
    fail_close = false;
    close_injected = true;
    return false;
}

static bool binary_late_failure(const char *mode, size_t expected)
{
    const char *argv[] = {self, mode, NULL};
    unsigned char buf[sizeof(payload) + 1] = {0};
    struct zcl_spawn_binary_observation o;
    buf[expected] = 42;
    close_injected = false;
    fail_close = true;
    struct zcl_result r = zcl_spawn_capture_binary(argv, buf, sizeof(payload), 5000, &o);
    fail_close = false;
    bool ok = close_injected && !r.ok && o.eof && !o.exit_observed && o.exit_code == -1 &&
        !o.timed_out && !o.overflow && o.output_len == expected &&
        memcmp(buf, payload, expected) == 0 && buf[expected] == 42;
    if (!ok)
        fprintf(stderr, "late cleanup (%s): injected=%d success=%d eof=%d observed=%d exit=%d\n",
                mode, close_injected, r.ok, o.eof, o.exit_observed, o.exit_code);
    return ok;
}
#endif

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

static bool descendant_stopped(const char *marker, DWORD wait_ms)
{
    if (strncmp(marker, "partial:", 8) != 0) return false;
    char *end = NULL;
    DWORD pid = strtoul(marker + 8, &end, 10);
    if (!pid || strcmp(end, tree_stderr) != 0) return false;
    HANDLE child = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!child) return GetLastError() == ERROR_INVALID_PARAMETER;
    bool stopped = WaitForSingleObject(child, wait_ms) == WAIT_OBJECT_0;
    CloseHandle(child);
    return stopped;
}

static bool timeout_tree(bool exit_early)
{
    const char *argv[] = {self, exit_early ? "orphan-tree" : "tree", NULL};
    char buf[128];
    bool timed_out = false;
    ULONGLONG start = GetTickCount64();
    int status = zcl_spawn_capture_merged_observed(argv, buf, sizeof(buf), 1500, &timed_out);
    ULONGLONG elapsed = GetTickCount64() - start;
    bool stopped = descendant_stopped(buf, 2000);
    bool ok = (exit_early ? status == 0 : status == 137) && timed_out &&
        elapsed < 4000 && stopped;
    if (!ok)
        fprintf(stderr, "timeout tree: early=%d status=%d timeout=%d elapsed=%llu ms "
                "stopped=%d output=%s\n", exit_early, status, timed_out,
                (unsigned long long)elapsed, stopped, buf);
    return ok;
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

static bool cancel_after_stderr(void *ctx)
{
    return strstr(ctx, tree_stderr) != NULL;
}

static bool cancellation_tree(void)
{
    const char *argv[] = {self, "tree", NULL};
    char buf[128] = {0};
    bool cancelled = false;
    struct zcl_spawn_measure usage;
    ULONGLONG start = GetTickCount64();
    int status = zcl_spawn_capture_merged_cancelable_measured(
        argv, buf, sizeof(buf), 5000, cancel_after_stderr, buf, &cancelled, &usage);
    return status == 137 && cancelled && usage.launched && usage.reaped &&
        usage.job_accounting_valid && GetTickCount64() - start < 4000 &&
        descendant_stopped(buf, 2000);
}

enum {
    QUEUED_DEADLINE_MS = 1000,
    TREE_MARKER_LEN = sizeof("partial:0000000000") + sizeof(tree_stderr) - 2,
};

struct queued_tree {
    struct zcl_spawn_measure usage;
    bool cancel, ready;
};

/* The first poll holds the reader until the root has written both streams.
 * The grandchild still holds the merged pipe when capture is interrupted. */
static bool interrupt_queued_tree(void *ctx)
{
    struct queued_tree *tree = ctx;
    HANDLE root = OpenProcess(SYNCHRONIZE, FALSE, (DWORD)tree->usage.pid);
    if (!root) return true;
    tree->ready = WaitForSingleObject(root, QUEUED_DEADLINE_MS) == WAIT_OBJECT_0;
    CloseHandle(root);
    if (!tree->ready || tree->cancel) return true;
    Sleep(QUEUED_DEADLINE_MS);
    return false;
}

static bool interrupted_binary_tree(bool cancel)
{
    const char *argv[] = {self, "binary-tree", NULL};
    struct queued_tree tree = {.cancel = cancel};
    struct zcl_spawn_binary_observation o;
    bool cancelled = false;
    unsigned char buf[TREE_MARKER_LEN + sizeof(payload) + 1];
    memset(buf, 42, sizeof(buf));
    size_t payload_len = sizeof(payload) - !cancel;
    size_t cap = TREE_MARKER_LEN + payload_len;
    ULONGLONG start = GetTickCount64();
    int status = zcl_spawn_exact_internal(argv, buf, cap, QUEUED_DEADLINE_MS,
        interrupt_queued_tree, &tree, &cancelled, true, &o, &tree.usage,
        NULL, NULL, NULL, NULL);
    ULONGLONG elapsed = GetTickCount64() - start;
    char marker[TREE_MARKER_LEN + 1] = {0};
    memcpy(marker, buf, TREE_MARKER_LEN);
    return tree.ready && status == (cancel ? -1 : 0) && cancelled == cancel &&
        o.timed_out == !cancel && o.exit_observed && o.exit_code == 0 && !o.eof &&
        o.output_len == cap && o.overflow == !cancel && buf[cap] == 42 &&
        memcmp(buf + TREE_MARKER_LEN, payload, payload_len) == 0 &&
        descendant_stopped(marker, 0) && elapsed < 4000;
}

static bool whole_tree_accounting(void)
{
    const char *argv[] = {self, "account-tree", NULL};
    char buf[ACCOUNT_IO + 64] = {0};
    struct zcl_spawn_measure usage;
    int status = zcl_spawn_capture_cancelable_measured(
        argv, buf, sizeof(buf), 8000, NULL, NULL, NULL, &usage);
    unsigned long long root_us = 0, grandchild_us = 0;
    bool observed = sscanf(buf + ACCOUNT_IO, "%llu %llu", &root_us, &grandchild_us) == 2;
    uint64_t tree_us = (uint64_t)(usage.cpu_user_us + usage.cpu_system_us);
    printf("Job accounting: user=%lld us, kernel=%lld us, root=%llu us, grandchild=%llu us, "
           "read=%llu B, write=%llu B, other=%llu B, peak=%llu B\n",
           (long long)usage.cpu_user_us, (long long)usage.cpu_system_us, root_us, grandchild_us,
           (unsigned long long)usage.job_read_bytes, (unsigned long long)usage.job_write_bytes,
           (unsigned long long)usage.job_other_bytes, (unsigned long long)usage.job_peak_memory_bytes);
    bool cpu_matches = observed && grandchild_us >= ACCOUNT_CPU_US &&
        tree_us + 1 >= root_us + grandchild_us;
    bool memory_matches = usage.job_peak_memory_bytes >= ACCOUNT_MEMORY && usage.max_rss_kib == 0;
    return status == 0 && usage.job_accounting_valid && cpu_matches && memory_matches &&
        usage.job_read_bytes >= ACCOUNT_IO && usage.job_write_bytes >= ACCOUNT_IO;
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

static bool invalid_image(bool *cleaned)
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
    *cleaned = DeleteFileW(temp) &&
        GetFileAttributesW(temp) == INVALID_FILE_ATTRIBUTES &&
        GetLastError() == ERROR_FILE_NOT_FOUND;
    return refused && *cleaned;
}

static bool missing_image(bool *cleaned)
{
    return refusal_handles_balanced(".\\z23-nonexistent-spawn-acceptance.exe") &&
        invalid_image(cleaned);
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

static int compare_latency(const void *left, const void *right)
{
    int64_t a = *(const int64_t *)left, b = *(const int64_t *)right;
    return (a > b) - (a < b);
}

static bool short_spawn_benchmark(void)
{
    const char *argv[] = {self, "exit", NULL};
    int64_t latency[100], total = 0;
    LARGE_INTEGER frequency, start, end;
    DWORD before, after;
    if (!QueryPerformanceFrequency(&frequency) ||
        !GetProcessHandleCount(GetCurrentProcess(), &before)) return false;
    for (size_t i = 0; i < sizeof(latency) / sizeof(*latency); i++) {
        char buf[1];
        if (!QueryPerformanceCounter(&start) ||
            zcl_spawn_capture(argv, buf, sizeof(buf), 5000) != 37 || buf[0] ||
            !QueryPerformanceCounter(&end)) return false;
        latency[i] = (end.QuadPart - start.QuadPart) * 1000000 / frequency.QuadPart;
        total += latency[i];
    }
    if (!GetProcessHandleCount(GetCurrentProcess(), &after)) return false;
    qsort(latency, 100, sizeof(*latency), compare_latency);
    long long delta = (long long)after - before;
    printf("100 short spawns: total=%lld us, mean=%lld us, p95=%lld us, max=%lld us, "
           "handle delta=%lld\n", (long long)total, (long long)(total / 100),
           (long long)latency[94], (long long)latency[99], delta);
    return delta == 0;
}

static void run_checks(void)
{
    /* First launch and temporary-file use initialize Win32 process state.
     * The refusal case also checks its own steady-state handle balance. */
    check_text();
    bool cleaned = false;
    report("missing or invalid executable and handle balance", missing_image(&cleaned));
    DWORD before = 0, after = 0;
    bool counted = GetProcessHandleCount(GetCurrentProcess(), &before) != 0;
    report("exact binary", exact_binary());
#if defined(ZCL_TESTING) && defined(ZCL_SPAWN_ACCEPTANCE_FAIL_JOB_CLOSE)
    report("late Job failure after binary output", binary_late_failure("binary", sizeof(payload)));
    report("late Job failure after nonzero exit", binary_late_failure("exit", 0));
#endif
    report("binary nonzero exit remains observed", binary_nonzero_exit());
    report("merged exact binary", merged_binary());
    report("binary overflow", binary_overflow());
    report("complete grandchild marker after direct child exits", delayed_grandchild());
    report("binary deadline after stdout EOF", binary_timeout_after_eof());
    report("timeout / partial output / descendant cleanup", timeout_tree(false));
    report("deadline after direct child exits kills descendant", timeout_tree(true));
    report("cancellation", cancellation());
    report("cancellation preserves output and drains grandchild", cancellation_tree());
    report("binary cancellation preserves queued stdout and stderr", interrupted_binary_tree(true));
    report("binary deadline preserves queued prefix and reports overflow", interrupted_binary_tree(false));
    report("whole-tree Job accounting", whole_tree_accounting());
    report("capture start initializes outputs on invalid arguments",
           capture_start_refused(self, true, false) && capture_start_refused(self, false, true));
    report("PATH lookup without a deadline", path_lookup());
    report("short spawn benchmark", short_spawn_benchmark());
    counted = GetProcessHandleCount(GetCurrentProcess(), &after) && counted;
    long long delta = (long long)after - before;
    printf("spawn capture handle delta=%lld, temp leftovers=%u\n", delta, !cleaned);
    report("supervisor handle and temp balance", counted && delta == 0 && cleaned);
}

int main(int argc, char **argv)
{
    DWORD n = GetModuleFileNameW(NULL, self_wide, sizeof(self_wide) / sizeof(*self_wide));
    if (!n || n >= sizeof(self_wide) / sizeof(*self_wide) ||
        !platform_windows_copy_utf8(self_wide, self, sizeof(self))) return 31;
    if (argc > 1) {
        if (strcmp(argv[1], "account-tree") == 0) return child_account_tree();
        if (strcmp(argv[1], "account-work") == 0) return child_account_work();
        if (strcmp(argv[1], "binary-tree") == 0) return child_tree(true, true);
        return child_run(argv[1], argc > 2 ? argv[2] : NULL);
    }
    run_checks();
    printf("spawn_capture Windows acceptance: %u failure(s)\n", failures);
    return failures != 0;
}

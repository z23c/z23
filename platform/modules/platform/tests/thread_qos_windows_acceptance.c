/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: prove native Windows background CPU, I/O and memory priorities,
 * repeat application, restoration, execution-speed QoS and fail-soft behavior.
 */

#include "platform/logical_cpu.h"
#include "util/thread_qos.h"

#include <inttypes.h>
#include <stdio.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>

#ifndef THREAD_MODE_BACKGROUND_END
#define THREAD_MODE_BACKGROUND_END 0x00020000
#endif

/* MinGW's winternl.h omits ThreadIoPriority from THREADINFOCLASS. */
enum {
    NT_THREAD_IO_PRIORITY = 22,
    CPU_PRIORITY_BACKGROUND = -4,
    IO_PRIORITY_VERY_LOW = 0,
    IO_PRIORITY_NORMAL = 2,
};

static thread_local struct {
    unsigned int calls;
    unsigned int info_class;
    uint32_t version;
    uint32_t control_mask;
    uint32_t state_mask;
    bool accepted;
} power_request;

static void observe_power_request(unsigned int info_class, uint32_t version,
                                  uint32_t control_mask, uint32_t state_mask,
                                  bool accepted)
{
    power_request.calls++;
    power_request.info_class = info_class;
    power_request.version = version;
    power_request.control_mask = control_mask;
    power_request.state_mask = state_mask;
    power_request.accepted = accepted;
}

static bool check_power_request(const char *phase, bool expected)
{
    printf("%s: execution-speed calls=%u class=%u version=%" PRIu32
           " control=%" PRIu32 " state=%" PRIu32 " accepted=%d\n",
           phase, power_request.calls, power_request.info_class,
           power_request.version, power_request.control_mask,
           power_request.state_mask, power_request.accepted);
    if (!expected) return power_request.calls == 0;
    return power_request.calls == 1 && power_request.info_class == 3 &&
           power_request.version == 1 && power_request.control_mask == 1 &&
           power_request.state_mask == 1 && power_request.accepted;
}

static bool check_priorities(HANDLE thread, const char *phase, bool background)
{
    int cpu = GetThreadPriority(thread);
    ULONG io = 0;
    NTSTATUS status = NtQueryInformationThread(
        thread, (THREADINFOCLASS)NT_THREAD_IO_PRIORITY, &io, sizeof(io), NULL);
    if (status != 0) {
        fprintf(stderr, "%s: NtQueryInformationThread failed (status=0x%08lx)\n",
                phase, (unsigned long)status);
        return false;
    }

    MEMORY_PRIORITY_INFORMATION memory = {0};
    if (!GetThreadInformation(thread, ThreadMemoryPriority, &memory,
                              sizeof(memory))) {
        fprintf(stderr, "%s: GetThreadInformation failed (error=%lu)\n",
                phase, GetLastError());
        return false;
    }

    printf("%s: cpu=%d io=%lu memory=%lu\n",
           phase, cpu, io, memory.MemoryPriority);
    if (background)
        return cpu == CPU_PRIORITY_BACKGROUND && io == IO_PRIORITY_VERY_LOW &&
               memory.MemoryPriority == MEMORY_PRIORITY_VERY_LOW;
    return cpu == THREAD_PRIORITY_NORMAL && io == IO_PRIORITY_NORMAL &&
           memory.MemoryPriority == MEMORY_PRIORITY_NORMAL;
}

static bool check_background(HANDLE thread, const char *phase, bool expect_eco_qos)
{
    power_request.calls = 0;
    platform_logical_cpu_test_observe_thread_power_request(observe_power_request);
    bool applied = zcl_thread_qos_background();
    platform_logical_cpu_test_observe_thread_power_request(NULL);
    bool priorities = check_priorities(thread, phase, true);
    bool throttling = check_power_request(phase, expect_eco_qos);
    printf("%s: applied=%d\n", phase, applied);
    return applied && priorities && throttling;
}

static DWORD WINAPI check_worker(void *arg)
{
    (void)arg;
    HANDLE thread = GetCurrentThread();
    if (!check_priorities(thread, "baseline", false))
        return 1;

    bool applied = check_background(thread, "background", true);
    bool reapplied = check_background(thread, "background again", true);

    bool ended = SetThreadPriority(thread, THREAD_MODE_BACKGROUND_END) != 0;
    if (!ended)
        fprintf(stderr, "THREAD_MODE_BACKGROUND_END failed (error=%lu)\n",
                GetLastError());
    bool restored = check_priorities(thread, "restored", false);
    return applied && reapplied && ended && restored ? 0 : 1;
}

struct priority_fault_case {
    const char *phase;
    unsigned int faults;
    bool expected_result;
    int expected_cpu;
};

static DWORD WINAPI check_priority_fault_worker(void *arg)
{
    const struct priority_fault_case *test = arg;
    HANDLE thread = GetCurrentThread();
    int before = GetThreadPriority(thread);
    zcl_thread_qos_test_set_faults(test->faults);
    bool applied = zcl_thread_qos_background();
    int after = GetThreadPriority(thread);
    printf("%s: applied=%d cpu=%d -> %d\n", test->phase, applied, before, after);
    return before == THREAD_PRIORITY_NORMAL && applied == test->expected_result &&
           after == test->expected_cpu ? 0 : 1;
}

static DWORD WINAPI check_eco_qos_fault_worker(void *arg)
{
    (void)arg;
    HANDLE thread = GetCurrentThread();
    if (!check_priorities(thread, "EcoQoS denial baseline", false))
        return 1;
    zcl_thread_qos_test_set_faults(ZCL_THREAD_QOS_TEST_DENY_ECO_QOS);
    return check_background(thread, "EcoQoS denied", false) ? 0 : 1;
}

static bool run_worker(LPTHREAD_START_ROUTINE entry, void *arg)
{
    HANDLE worker = CreateThread(NULL, 0, entry, arg, 0, NULL);
    if (!worker) {
        fprintf(stderr, "CreateThread failed (error=%lu)\n", GetLastError());
        return false;
    }
    DWORD exit_code = 1;
    bool joined = WaitForSingleObject(worker, INFINITE) == WAIT_OBJECT_0 &&
                  GetExitCodeThread(worker, &exit_code);
    if (!joined)
        fprintf(stderr, "joining worker failed (error=%lu)\n", GetLastError());
    bool closed = CloseHandle(worker) != 0;
    if (!closed)
        fprintf(stderr, "CloseHandle failed (error=%lu)\n", GetLastError());
    return joined && closed && exit_code == 0;
}

static bool run_all_cases(void)
{
    static struct priority_fault_case fallback = {
        "background mode denied", ZCL_THREAD_QOS_TEST_DENY_BACKGROUND_MODE,
        true, THREAD_PRIORITY_BELOW_NORMAL,
    };
    static struct priority_fault_case denied = {
        "background mode and fallback denied",
        ZCL_THREAD_QOS_TEST_DENY_BACKGROUND_MODE | ZCL_THREAD_QOS_TEST_DENY_BELOW_NORMAL,
        false, THREAD_PRIORITY_NORMAL,
    };
    bool normal = run_worker(check_worker, NULL);
    bool cpu_fallback = run_worker(check_priority_fault_worker, &fallback);
    bool cpu_denied = run_worker(check_priority_fault_worker, &denied);
    bool eco_denied = run_worker(check_eco_qos_fault_worker, NULL);
    return normal && cpu_fallback && cpu_denied && eco_denied;
}

int main(void)
{
    /* Warm up one-time CRT/OS lazy handles (e.g. MSVCRT first CreateThread/log)
     * before measuring steady-state process handle delta across a full pass. */
    bool warmup = run_all_cases();

    HANDLE process = GetCurrentProcess();
    DWORD before = 0, after = 0;
    if (!GetProcessHandleCount(process, &before)) {
        fprintf(stderr, "GetProcessHandleCount before failed (error=%lu)\n",
                GetLastError());
        return 1;
    }

    bool measured = run_all_cases();

    if (!GetProcessHandleCount(process, &after)) {
        fprintf(stderr, "GetProcessHandleCount after failed (error=%lu)\n",
                GetLastError());
        return 1;
    }
    printf("handle delta = %lld (%lu -> %lu)\n",
           (long long)after - before, (unsigned long)before, (unsigned long)after);
    if (!warmup || !measured || before != after) {
        fputs("thread_qos_windows_acceptance: FAIL\n", stderr);
        return 1;
    }
    puts("thread_qos_windows_acceptance: PASS");
    return 0;
}

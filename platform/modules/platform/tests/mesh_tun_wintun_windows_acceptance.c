/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Qualify the Wintun port on Windows without installing a driver.
 */
#if defined(_WIN32)
#include "adapters/outbound/network/mesh_tun_device.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <ifdef.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* The fixture phase resolves Wintun exports from this executable. The adapter
 * still opens, owns and closes a session through its normal entry points.
 * Route inspection, module lifetime, threads and events use real Win32 APIs.
 * During the DLL refusal phase the import wrapper forwards the actual call
 * and every argument to the Windows loader. */
static bool use_session_fixture;
static HANDLE fixture_readable;
static bool fixture_adapter_closed;
static struct wintun_adapter { int unused; } fixture_adapter;
static struct wintun_session { int unused; } fixture_session;

extern HMODULE (WINAPI *__real___imp_LoadLibraryExW)(LPCWSTR, HANDLE, DWORD);

static HMODULE WINAPI fixture_load(LPCWSTR name, HANDLE file, DWORD flags)
{
    if (!use_session_fixture)
        return __real___imp_LoadLibraryExW(name, file, flags);
    if (wcscmp(name, L"wintun.dll") != 0 || file || flags != LOAD_LIBRARY_SEARCH_SYSTEM32) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    HMODULE module = NULL;
    return GetModuleHandleExW(0, NULL, &module) ? module : NULL;
}

HMODULE (WINAPI *__wrap___imp_LoadLibraryExW)(LPCWSTR, HANDLE, DWORD) = fixture_load;

__declspec(dllexport) struct wintun_adapter *WINAPI WintunCreateAdapter(
    LPCWSTR name, LPCWSTR type, const GUID *guid)
{
    if (!name || wcslen(name) != 36 || wcsncmp(name, L"Z23-", 4) != 0 ||
        !type || wcscmp(type, L"Z23") != 0 || guid) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    return &fixture_adapter;
}

__declspec(dllexport) struct wintun_adapter *WINAPI WintunOpenAdapter(LPCWSTR name)
{
    (void)name;
    SetLastError(ERROR_NOT_SUPPORTED);
    return NULL;
}

__declspec(dllexport) void WINAPI WintunCloseAdapter(struct wintun_adapter *adapter)
{
    fixture_adapter_closed = adapter == &fixture_adapter && !fixture_readable;
}

__declspec(dllexport) void WINAPI WintunGetAdapterLUID(
    struct wintun_adapter *adapter, NET_LUID *luid)
{
    (void)adapter;
    /* No native interface belongs to the fixture. */
    luid->Value = 0;
}

__declspec(dllexport) struct wintun_session *WINAPI WintunStartSession(
    struct wintun_adapter *adapter, DWORD capacity)
{
    if (adapter != &fixture_adapter || capacity == 0 || fixture_readable) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    fixture_readable = CreateEventW(NULL, FALSE, FALSE, NULL);
    return fixture_readable ? &fixture_session : NULL;
}

__declspec(dllexport) void WINAPI WintunEndSession(struct wintun_session *session)
{
    if (session == &fixture_session && CloseHandle(fixture_readable))
        fixture_readable = NULL;
}

__declspec(dllexport) HANDLE WINAPI WintunGetReadWaitEvent(struct wintun_session *session)
{
    return session == &fixture_session ? fixture_readable : NULL;
}

__declspec(dllexport) BYTE *WINAPI WintunReceivePacket(struct wintun_session *session,
                                                       DWORD *length)
{
    (void)session;
    *length = 0;
    SetLastError(ERROR_NO_MORE_ITEMS);
    return NULL;
}

__declspec(dllexport) void WINAPI WintunReleaseReceivePacket(struct wintun_session *session,
                                                              const BYTE *packet)
{
    (void)session;
    (void)packet;
}

__declspec(dllexport) BYTE *WINAPI WintunAllocateSendPacket(struct wintun_session *session,
                                                            DWORD length)
{
    (void)session;
    (void)length;
    SetLastError(ERROR_NOT_SUPPORTED);
    return NULL;
}

__declspec(dllexport) void WINAPI WintunSendPacket(struct wintun_session *session,
                                                    const BYTE *packet)
{
    (void)session;
    (void)packet;
}

static bool check(bool condition, const char *message)
{
    if (!condition)
        fprintf(stderr, "mesh_tun_wintun: FAIL: %s\n", message);
    return condition;
}

static bool check_win32(bool condition, const char *operation)
{
    if (!condition)
        fprintf(stderr, "mesh_tun_wintun: FAIL: %s (Win32 %lu)\n", operation, GetLastError());
    return condition;
}

static bool no_system_wintun(void)
{
    wchar_t system_dir[MAX_PATH], dll[MAX_PATH];
    UINT size = GetSystemDirectoryW(system_dir, MAX_PATH);
    if (!check_win32(size > 0 && size < MAX_PATH, "GetSystemDirectoryW"))
        return false;
    if (!check(swprintf(dll, MAX_PATH, L"%ls\\wintun.dll", system_dir) > 0, "format System32 path"))
        return false;
    if (GetFileAttributesW(dll) != INVALID_FILE_ATTRIBUTES)
        return check(false, "refusal test requires a host without System32 wintun.dll");
    return check_win32(GetLastError() == ERROR_FILE_NOT_FOUND, "check System32 wintun.dll absence");
}

struct decoy_fixture {
    wchar_t dir[MAX_PATH];
    wchar_t dll[MAX_PATH];
    wchar_t old_cwd[MAX_PATH];
    wchar_t old_path[32767];
    bool path_existed;
    bool path_changed;
    bool cwd_changed;
    bool dir_created;
    bool dll_created;
};

static bool create_decoy(struct decoy_fixture *fixture)
{
    wchar_t temp[MAX_PATH];
    DWORD size = GetTempPathW(MAX_PATH, temp);
    if (!check_win32(size > 0 && size < MAX_PATH, "GetTempPathW"))
        return false;
    unsigned long nonce[2];
    NTSTATUS random = BCryptGenRandom(NULL, (PUCHAR)nonce, sizeof(nonce),
                                     BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!check(random == 0, "generate temporary directory name"))
        return false;
    if (!check(swprintf(fixture->dir, MAX_PATH, L"%lsz23-wintun-%08lx%08lx",
                        temp, nonce[0], nonce[1]) > 0, "format temporary directory") ||
        !check(swprintf(fixture->dll, MAX_PATH, L"%ls\\wintun.dll", fixture->dir) > 0,
               "format decoy path"))
        return false;
    fixture->dir_created = CreateDirectoryW(fixture->dir, NULL) != 0;
    if (!check_win32(fixture->dir_created, "create temporary directory"))
        return false;
    HANDLE file = CreateFileW(fixture->dll, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (!check_win32(file != INVALID_HANDLE_VALUE, "create decoy wintun.dll"))
        return false;
    fixture->dll_created = true;
    const char bytes[] = "Wintun acceptance decoy";
    DWORD written = 0;
    bool wrote = check_win32(WriteFile(file, bytes, sizeof(bytes), &written, NULL) != 0,
                             "write decoy") && check(written == sizeof(bytes), "write full decoy");
    bool closed = check_win32(CloseHandle(file) != 0, "close decoy file");
    return wrote && closed;
}

static bool set_ambient_paths(struct decoy_fixture *fixture)
{
    DWORD size = GetCurrentDirectoryW(MAX_PATH, fixture->old_cwd);
    if (!check_win32(size > 0 && size < MAX_PATH, "save working directory"))
        return false;
    SetLastError(ERROR_SUCCESS);
    size = GetEnvironmentVariableW(L"PATH", fixture->old_path, 32767);
    DWORD error = GetLastError();
    if (!check_win32(size < 32767 && (size || error == ERROR_SUCCESS ||
                                     error == ERROR_ENVVAR_NOT_FOUND), "save PATH"))
        return false;
    fixture->path_existed = size != 0 || error != ERROR_ENVVAR_NOT_FOUND;
    wchar_t path[32767];
    if (!check(swprintf(path, 32767, L"%ls;%ls", fixture->dir, fixture->old_path) > 0,
               "prepend decoy directory to PATH"))
        return false;
    fixture->path_changed = SetEnvironmentVariableW(L"PATH", path) != 0;
    if (!check_win32(fixture->path_changed, "set PATH"))
        return false;
    fixture->cwd_changed = SetCurrentDirectoryW(fixture->dir) != 0;
    return check_win32(fixture->cwd_changed, "enter decoy directory");
}

static bool cleanup_decoy(const struct decoy_fixture *fixture)
{
    bool ok = true;
    if (fixture->cwd_changed)
        ok &= check_win32(SetCurrentDirectoryW(fixture->old_cwd) != 0, "restore working directory");
    if (fixture->path_changed)
        ok &= check_win32(SetEnvironmentVariableW(L"PATH", fixture->path_existed ?
                            fixture->old_path : NULL) != 0, "restore PATH");
    if (fixture->dll_created)
        ok &= check_win32(DeleteFileW(fixture->dll) != 0, "delete decoy");
    if (fixture->dir_created)
        ok &= check_win32(RemoveDirectoryW(fixture->dir) != 0, "remove temporary directory");
    return ok;
}

static bool verify_loader_refusal(struct mesh_tun_device_port port, const wchar_t *dll,
                                  bool report)
{
    /* A search that reaches this file returns BAD_EXE_FORMAT, not MOD_NOT_FOUND. */
    HMODULE control = LoadLibraryExW(dll, NULL, 0);
    DWORD control_error = GetLastError();
    if (control)
        FreeLibrary(control);
    if (!check(!control && control_error == ERROR_BAD_EXE_FORMAT,
               "explicit decoy lookup must fail with ERROR_BAD_EXE_FORMAT"))
        return false;
    struct mesh_tun_error error = {0};
    enum mesh_tun_status status = port.open(&port.self, &error);
    bool ok = status == MESH_TUN_ERROR && !port.self && error.operation &&
        strcmp(error.operation, "load wintun.dll from System32") == 0 &&
        error.native_code == ERROR_MOD_NOT_FOUND && !GetModuleHandleW(L"wintun.dll");
    if (report || !ok)
        printf("DLL lookup with decoy in PATH and CWD: status=%d Win32=%lu operation=%s; "
               "explicit decoy Win32=%lu\n", status, error.native_code,
               error.operation ? error.operation : "(none)", control_error);
    port.close(&port.self);
    return check(ok, "reject ambient wintun.dll and leave self NULL");
}

static bool check_dll_search(struct mesh_tun_device_port port, bool report)
{
    struct decoy_fixture fixture = {0};
    bool ok = create_decoy(&fixture) && set_ambient_paths(&fixture) &&
              verify_loader_refusal(port, fixture.dll, report);
    bool cleaned = cleanup_decoy(&fixture);
    return ok && cleaned;
}

static const struct mesh_tun_l3 route_candidate = {.ipv4 = {100, 64, 250, 1},
    .ipv4_prefix = 30, .ipv6 = {0xfd, 0, 0x7a, 0x32, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
    .ipv6_prefix = 64, .enable_ipv6 = true, .mtu = 1400};

static bool prefix_matches(const uint8_t *a, const uint8_t *b, unsigned bits)
{
    for (unsigned bit = 0; bit < bits; ++bit)
        if ((a[bit / 8] ^ b[bit / 8]) & (0x80u >> (bit % 8)))
            return false;
    return true;
}

static bool candidate_is_clear(const MIB_IPFORWARD_TABLE2 *routes, ADDRESS_FAMILY family,
                               const uint8_t *address, unsigned bits)
{
    for (ULONG i = 0; i < routes->NumEntries; ++i) {
        const IP_ADDRESS_PREFIX *route = &routes->Table[i].DestinationPrefix;
        if (route->Prefix.si_family != family || route->PrefixLength == 0)
            continue;
        const uint8_t *destination = family == AF_INET
            ? (const uint8_t *)&route->Prefix.Ipv4.sin_addr
            : (const uint8_t *)&route->Prefix.Ipv6.sin6_addr;
        unsigned shared = route->PrefixLength < bits ? route->PrefixLength : bits;
        if (prefix_matches(address, destination, shared))
            return false;
    }
    return true;
}

static bool find_clear_route(struct mesh_tun_l3 *config)
{
    MIB_IPFORWARD_TABLE2 *routes = NULL;
    DWORD status = GetIpForwardTable2(AF_UNSPEC, &routes);
    if (status != NO_ERROR || !routes) {
        fprintf(stderr, "GetIpForwardTable2 for route candidates failed (Win32 %lu)\n", status);
        return false;
    }
    bool ipv4_clear = false, ipv6_clear = false;
    /* Try one /30 in each /24 of the shared IPv4 address space. */
    for (unsigned subnet = 0; subnet < 64 * 256 && !ipv4_clear; ++subnet) {
        config->ipv4[1] = 64 + subnet / 256;
        config->ipv4[2] = (250 + subnet) % 256;
        ipv4_clear = candidate_is_clear(routes, AF_INET, config->ipv4, config->ipv4_prefix);
    }
    for (unsigned subnet = 0; subnet < 16 && !ipv6_clear; ++subnet) {
        config->ipv6[5] = subnet;
        ipv6_clear = candidate_is_clear(routes, AF_INET6, config->ipv6, config->ipv6_prefix);
    }
    FreeMibTable(routes);
    return check(ipv4_clear && ipv6_clear, "find clear IPv4 and IPv6 route candidates");
}

static bool check_route(struct mesh_tun_device_port port, const struct mesh_tun_l3 *config,
                        enum mesh_tun_conflict expected, const char *label, bool report)
{
    struct mesh_tun_error error = {"stale error", 1};
    enum mesh_tun_conflict conflict = port.inspect_conflicts(port.self, config, &error);
    bool typed = expected == MESH_TUN_CONFLICT_CLEAR
        ? !error.operation && error.native_code == ERROR_SUCCESS
        : error.operation && error.native_code == ERROR_INVALID_DATA;
    bool ok = conflict == expected && typed;
    if (report || !ok)
        printf("GetIpForwardTable2 %s: %s (result=%d Win32=%lu)\n", label,
               ok ? (conflict == MESH_TUN_CONFLICT_CLEAR ? "clear" : "overlap") : "unexpected",
               conflict, error.native_code);
    return check(ok, "classify live non-default route overlaps");
}

static bool check_live_routes(struct mesh_tun_device_port port, bool report)
{
    struct mesh_tun_l3 loopback4 = {.ipv4 = {127, 0, 0, 1}, .ipv4_prefix = 8, .mtu = 1400};
    struct mesh_tun_l3 clear = route_candidate;
    if (!find_clear_route(&clear))
        return false;
    struct mesh_tun_l3 loopback6 = clear;
    memset(loopback6.ipv6, 0, sizeof(loopback6.ipv6));
    loopback6.ipv6[15] = 1;
    loopback6.ipv6_prefix = 128;
    if (report)
        printf("Selected %u.%u.%u.%u/30 + fd00:7a32:33%02x::1/64\n",
               clear.ipv4[0], clear.ipv4[1], clear.ipv4[2], clear.ipv4[3], clear.ipv6[5]);
    return check_route(port, &clear, MESH_TUN_CONFLICT_CLEAR, "selected pair", report) &&
           check_route(port, &loopback4, MESH_TUN_CONFLICT_OVERLAP, "127.0.0.1/8", report) &&
           check_route(port, &loopback6, MESH_TUN_CONFLICT_OVERLAP, "::1/128", report);
}

struct wait_case {
    struct mesh_tun_device_port port;
    enum mesh_tun_status result;
    HANDLE entered;
};

static thread_local PVOID volatile use_wait_rendezvous;
extern DWORD (WINAPI *__real___imp_WaitForMultipleObjects)(DWORD, const HANDLE *, BOOL, DWORD);
static DWORD WINAPI fixture_wait(DWORD count, const HANDLE *handles, BOOL wait_all, DWORD timeout)
{
    HANDLE entered = count == 2 ? InterlockedExchangePointer(&use_wait_rendezvous, NULL) : NULL;
    if (entered && !SetEvent(entered))
        return WAIT_FAILED;
    return __real___imp_WaitForMultipleObjects(count, handles, wait_all, timeout);
}
DWORD (WINAPI *__wrap___imp_WaitForMultipleObjects)(DWORD, const HANDLE *, BOOL, DWORD) = fixture_wait;

static DWORD WINAPI wait_worker(LPVOID arg)
{
    struct wait_case *test = arg;
    use_wait_rendezvous = test->entered;
    test->result = test->port.wait_ready(test->port.self);
    return 0;
}

static bool check_wait(struct mesh_tun_device_port port, bool wake_blocked,
                       enum mesh_tun_status expected)
{
    struct wait_case test = {.port = port, .result = MESH_TUN_ERROR,
                             .entered = CreateEventW(NULL, FALSE, FALSE, NULL)};
    if (!check_win32(test.entered != NULL, "create reader rendezvous event"))
        return false;
    HANDLE thread = CreateThread(NULL, 0, wait_worker, &test, 0, NULL);
    if (!check_win32(thread != NULL, "start wait_ready worker")) {
        CloseHandle(test.entered);
        return false;
    }
    bool ok = check(WaitForSingleObject(test.entered, 5000) == WAIT_OBJECT_0,
                    "reader reaches WaitForMultipleObjects");
    if (wake_blocked) {
        /* wait_ready waits indefinitely while both fixture events are clear. */
        ok &= check(WaitForSingleObject(thread, 100) == WAIT_TIMEOUT, "reader remains blocked");
        ULONGLONG start = GetTickCount64();
        ok &= check(port.wake(port.self) == MESH_TUN_OK, "wake signals the stop event");
        ok &= check(WaitForSingleObject(thread, 1000) == WAIT_OBJECT_0 &&
                    GetTickCount64() - start < 1000, "wake releases reader within one second");
    }
    if (!check(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0, "join reader within deadline")) {
        CloseHandle(thread);
        CloseHandle(test.entered);
        /* The worker may still be using test and port.self. */
        exit(EXIT_FAILURE);
    }
    ok &= check_win32(CloseHandle(thread) != 0, "close reader thread handle");
    ok &= check_win32(CloseHandle(test.entered) != 0, "close reader rendezvous event");
    return check(test.result == expected, "reader returns expected readiness status") && ok;
}

static bool check_ready_and_stop(struct mesh_tun_device_port port, bool report)
{
    bool ok = check_win32(SetEvent(fixture_readable) != 0, "signal native readable event") &&
              check_wait(port, false, MESH_TUN_OK) &&
              check_wait(port, true, MESH_TUN_STOPPED) &&
              check_win32(SetEvent(fixture_readable) != 0, "signal readable with stop set") &&
              check_wait(port, false, MESH_TUN_STOPPED) &&
              check_wait(port, false, MESH_TUN_STOPPED);
    if (ok && report)
        puts("Win32 wait_ready/wake: readable, blocked reader stopped, stop persists and wins");
    return ok;
}

static bool check_closed(struct mesh_tun_device_port port)
{
    uint8_t packet[20] = {0x45};
    size_t length = 20;
    port.close(NULL);
    port.close(&port.self);
    port.close(&port.self);
    return check(port.self == NULL, "double close leaves self NULL") &&
           check(port.read_packet(port.self, packet, sizeof(packet), &length) == MESH_TUN_CLOSED &&
                 length == 0, "closed read clears length") &&
           check(port.write_packet(port.self, packet, sizeof(packet)) == MESH_TUN_CLOSED,
                 "closed write refuses") &&
           check(port.wait_ready(port.self) == MESH_TUN_CLOSED, "closed wait refuses") &&
           check(port.wake(port.self) == MESH_TUN_CLOSED, "closed wake refuses") &&
           check(port.inspect_conflicts(port.self, &route_candidate, NULL) == MESH_TUN_CONFLICT_UNCERTAIN,
                 "closed route inspection refuses");
}

static bool invalid_route(struct mesh_tun_device_port port, const struct mesh_tun_l3 *config)
{
    struct mesh_tun_error error = {0};
    return check(port.inspect_conflicts(port.self, config, &error) == MESH_TUN_CONFLICT_UNCERTAIN &&
                 error.operation && error.native_code == ERROR_INVALID_PARAMETER,
                 "invalid L3 configuration is uncertain");
}

static bool check_invalid_routes(struct mesh_tun_device_port port)
{
    struct mesh_tun_l3 bad = route_candidate;
    bad.ipv4_prefix = 0;
    bool ok = invalid_route(port, NULL) && invalid_route(port, &bad);
    bad.ipv4_prefix = 33;
    ok &= invalid_route(port, &bad);
    bad = route_candidate;
    bad.ipv6_prefix = 129;
    ok &= invalid_route(port, &bad);
    bad = route_candidate;
    bad.mtu = 1279;
    ok &= invalid_route(port, &bad);
    struct mesh_tun_error error = {0};
    struct mesh_tun_l3_result result = port.configure_l3(port.self, &bad, &error);
    return check(result.status == MESH_TUN_ERROR && result.conflict == MESH_TUN_CONFLICT_UNCERTAIN &&
                 !result.ipv4_ready && !result.ipv6_ready && error.operation &&
                 error.native_code == ERROR_INVALID_PARAMETER &&
                 port.wake(port.self) == MESH_TUN_CLOSED,
                 "invalid L3 configuration releases the session") && ok;
}

static bool check_session(struct mesh_tun_device_port port, bool report)
{
    struct mesh_tun_error error = {0};
    use_session_fixture = true;
    fixture_adapter_closed = false;
    enum mesh_tun_status status = port.open(&port.self, &error);
    use_session_fixture = false;
    if (status != MESH_TUN_OK)
        fprintf(stderr, "fixture open: status=%d Win32=%lu operation=%s\n", status,
                error.native_code, error.operation ? error.operation : "(none)");
    bool ok = check(status == MESH_TUN_OK && port.self, "open Wintun fixture session") &&
              check_live_routes(port, report) && check_ready_and_stop(port, report) &&
              check_invalid_routes(port);
    port.close(&port.self);
    ok &= check(fixture_adapter_closed && !fixture_readable, "fixture ended and closed");
    ok &= check_closed(port);
    if (ok && report)
        puts("Invalid L3, NULL slot, NULL/double close and closed I/O: refused safely");
    return ok;
}

static bool run_checks(struct mesh_tun_device_port port, bool report)
{
    struct mesh_tun_error error = {0};
    return check(port.open(NULL, &error) == MESH_TUN_ERROR &&
                 error.operation && error.native_code == ERROR_INVALID_PARAMETER,
                 "NULL open slot refuses") &&
           check_dll_search(port, report) && check_session(port, report);
}

static bool check_port(struct mesh_tun_device_port port)
{
    return check(!port.self && port.open && port.close && port.configure_l3 &&
                 port.inspect_conflicts && port.read_packet && port.write_packet &&
                 port.wait_ready && port.wake, "complete Wintun port with NULL self");
}

int main(void)
{
    struct mesh_tun_device_port port = mesh_tun_wintun_device();
    if (!check_port(port))
        return EXIT_FAILURE;
    puts("Wintun port: all eight operations present; initial self is NULL");
    if (!no_system_wintun() || !run_checks(port, false))
        return EXIT_FAILURE;
    DWORD before, after;
    if (!check_win32(GetProcessHandleCount(GetCurrentProcess(), &before) != 0, "count handles before"))
        return EXIT_FAILURE;
    enum { iterations = 4 };
    for (int i = 0; i < iterations; ++i)
        if (!run_checks(port, i == iterations - 1))
            return EXIT_FAILURE;
    if (!check_win32(GetProcessHandleCount(GetCurrentProcess(), &after) != 0, "count handles after"))
        return EXIT_FAILURE;
    printf("After warm-up, %d iterations: handles before=%lu after=%lu delta=%lld; "
           "temporary directories removed\n", iterations, before, after,
           (long long)after - (long long)before);
    if (!check(before == after, "zero process handle delta"))
        return EXIT_FAILURE;
    puts("mesh_tun_wintun_windows_acceptance: PASS");
    return EXIT_SUCCESS;
}
#else
typedef int mesh_tun_wintun_windows_acceptance_not_built;
#endif

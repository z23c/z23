/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Exercise live Windows notification subscriptions and mesh route refresh.
 */
#include "adapters/outbound/network/network_change.h"
#include "config/boot_mesh_route.h"
#include "net/connman.h"
#include "net/netbase.h"

#include <windows.h>
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

enum { CHURN_CYCLES = 50, WAKE_LIMIT_MS = 2000 };
static const uint32_t network_burst =
    ZCL_NET_CHANGE_INTERFACE | ZCL_NET_CHANGE_ROUTE | ZCL_NET_CHANGE_ADDRESS;
static const char route_id[] =
    "0000000000000000000000000000000000000000000000000000000000000001";
static const char refused_id[] =
    "0000000000000000000000000000000000000000000000000000000000000002";
static struct connman fixture_connman;
static unsigned hints;
static _Atomic unsigned redial_wakes;

bool netbase_onlynet_onion(void) { return false; }

/* The composition code is real. Record its effects at the dialer boundary. */
bool connman_queue_dht_hint(struct connman *cm, const struct net_address *addr)
{
    if (cm != &fixture_connman || !(addr->nServices & NODE_NOISE_HYBRID))
        return false;
    hints++;
    return true;
}

void boot_mesh_redial_wake(void);
void boot_mesh_redial_wake(void)
{
    atomic_fetch_add_explicit(&redial_wakes, 1, memory_order_relaxed);
}

struct delivery {
    HANDLE ready;
    _Atomic uint64_t generation;
    _Atomic uint32_t events;
};

static void receive_change(uint64_t generation, uint32_t events, void *ctx)
{
    struct delivery *result = ctx;
    boot_mesh_route_on_network_change(generation, events, NULL);
    atomic_store_explicit(&result->events, events, memory_order_relaxed);
    atomic_store_explicit(&result->generation, generation, memory_order_release);
    SetEvent(result->ready);
}

static bool open_port(struct network_change_port *port)
{
    *port = network_change_default();
    struct network_change_error error;
    if (port->open && port->open(&port->self, NULL, NULL, &error))
        return true;
    if (port->open)
        fprintf(stderr, "%s failed (%lu)\n", error.operation, error.native_code);
    else
        fputs("native network change port missing\n", stderr);
    return false;
}

static bool close_port(struct network_change_port *port)
{
    struct network_change_error error;
    if (port->close(&port->self, &error))
        return port->self == NULL;
    fprintf(stderr, "%s failed (%lu)\n", error.operation, error.native_code);
    return false;
}

static bool expect_delivery(struct network_change_port *port, struct delivery *result,
                            uint64_t generation, uint32_t events, ULONGLONG *slowest)
{
    ULONGLONG started = GetTickCount64();
    if (WaitForSingleObject(result->ready, WAKE_LIMIT_MS) != WAIT_OBJECT_0)
        return false;
    ULONGLONG elapsed = GetTickCount64() - started;
    if (elapsed > *slowest)
        *slowest = elapsed;
    struct network_change_snapshot snapshot = port->poll_generation(port->self);
    return elapsed < WAKE_LIMIT_MS &&
        atomic_load_explicit(&result->generation, memory_order_acquire) == generation &&
        atomic_load_explicit(&result->events, memory_order_relaxed) == events &&
        snapshot.generation == generation && snapshot.events == events;
}

static bool expect_batch(struct network_change_port *port, struct delivery *result,
                         uint64_t generation, uint32_t events, ULONGLONG *slowest)
{
    network_change_win_inject(port->self, events);
    return expect_delivery(port, result, generation, events, slowest);
}

static bool wait_for_processed_batch(struct network_change_port *port)
{
    ULONGLONG started = GetTickCount64();
    while (GetTickCount64() - started < WAKE_LIMIT_MS) {
        if (network_change_win_batch_processed(port->self))
            return true;
        Sleep(1);
    }
    return false;
}

static enum boot_mesh_route_result route_step(const char id[65],
    enum boot_mesh_route_observation observation, uint64_t now_ms)
{
    struct net_address endpoint = {.svc.port = 20023};
    uint8_t attempts;
    return boot_mesh_route_test_step(id, &endpoint, observation, true, now_ms,
                                     &fixture_connman, &attempts);
}

static bool route_pending(uint64_t now_ms, unsigned expected_hints)
{
    return route_step(route_id, BOOT_MESH_ROUTE_OBS_NONE, now_ms) ==
        BOOT_MESH_ROUTE_PENDING && hints == expected_hints;
}

static bool replay_before_subscribe(struct network_change_port *port, struct delivery *result,
                                    ULONGLONG *slowest)
{
    network_change_win_inject(port->self, network_burst);
    return wait_for_processed_batch(port) && redial_wakes == 0 &&
        port->subscribe(port->self, receive_change, result) &&
        expect_delivery(port, result, 1, network_burst, slowest) && redial_wakes == 1;
}

static bool route_refresh(struct network_change_port *port, struct delivery *result,
                          ULONGLONG *slowest)
{
    if (!route_pending(1000, 1) ||
        route_step(refused_id, BOOT_MESH_ROUTE_OBS_WRONG_NOISE, 1000) !=
            BOOT_MESH_ROUTE_IDENTITY_MISMATCH)
        return false;
    if (!replay_before_subscribe(port, result, slowest))
        return false;
    if (!route_pending(1001, 2) ||
        route_step(refused_id, BOOT_MESH_ROUTE_OBS_MATCHED_NOISE, 1001) !=
            BOOT_MESH_ROUTE_IDENTITY_MISMATCH)
        return false;
    if (!expect_batch(port, result, 2, ZCL_NET_CHANGE_POWER_SUSPEND, slowest) ||
        redial_wakes != 1 || !route_pending(1002, 2))
        return false;
    return expect_batch(port, result, 3, ZCL_NET_CHANGE_POWER_RESUME, slowest) &&
        redial_wakes == 2 && route_pending(1003, 3);
}

static bool exercise_subscription(ULONGLONG *slowest)
{
    struct network_change_port port;
    if (!open_port(&port))
        return false;
    puts("live subscriptions: interface, route, unicast address, suspend/resume");
    struct delivery result = {.ready = CreateEventW(NULL, FALSE, FALSE, NULL)};
    struct network_change_snapshot initial = port.poll_generation(port.self);
    bool ok = initial.generation == 0 && initial.events == 0 && result.ready &&
        route_refresh(&port, &result, slowest);
    bool closed = close_port(&port);
    if (result.ready)
        CloseHandle(result.ready);
    puts(ok ? "pre-subscription replay and route refresh: PASS" :
              "pre-subscription replay and route refresh: FAIL");
    return ok && closed;
}

struct power_race {
    struct network_change_port port;
    void *context;
    HANDLE entered;
    HANDLE release;
    HANDLE draining;
    bool wake_live;
    bool closed;
};

static DWORD WINAPI slow_power_callback(LPVOID ctx)
{
    struct power_race *race = ctx;
    race->wake_live = network_change_win_power_callback(race->context, race->entered,
                                                       race->release);
    return 0;
}

static DWORD WINAPI close_during_power_callback(LPVOID ctx)
{
    struct power_race *race = ctx;
    race->closed = close_port(&race->port);
    return 0;
}

static void join_thread(HANDLE thread)
{
    if (WaitForSingleObject(thread, WAKE_LIMIT_MS) != WAIT_OBJECT_0) {
        fputs("network change acceptance thread did not finish\n", stderr);
        exit(EXIT_FAILURE);
    }
    CloseHandle(thread);
}

static bool race_power_close(struct power_race *race)
{
    HANDLE callback = CreateThread(NULL, 0, slow_power_callback, race, 0, NULL);
    if (!callback)
        return false;
    HANDLE closer = NULL;
    if (WaitForSingleObject(race->entered, WAKE_LIMIT_MS) == WAIT_OBJECT_0)
        closer = CreateThread(NULL, 0, close_during_power_callback, race, 0, NULL);
    bool drained = closer && WaitForSingleObject(race->draining, WAKE_LIMIT_MS) == WAIT_OBJECT_0;
    bool blocked = drained && WaitForSingleObject(closer, 0) == WAIT_TIMEOUT;
    bool ignored = drained && !network_change_win_power_callback(race->context, NULL, NULL);
    SetEvent(race->release);
    join_thread(callback);
    if (closer)
        join_thread(closer);
    return blocked && ignored && race->wake_live && race->closed;
}

static bool run_power_race(struct power_race *race)
{
    race->context = network_change_win_power_context(race->port.self);
    race->entered = CreateEventW(NULL, FALSE, FALSE, NULL);
    race->release = CreateEventW(NULL, FALSE, FALSE, NULL);
    race->draining = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!race->entered || !race->release || !race->draining)
        return false;
    network_change_win_power_drain_event(race->draining);
    bool ok = race_power_close(race);
    network_change_win_power_drain_event(NULL);
    return ok;
}

static bool exercise_power_close(void)
{
    DWORD before, after;
    HANDLE process = GetCurrentProcess();
    struct power_race race = {0};
    if (!GetProcessHandleCount(process, &before) || !open_port(&race.port))
        return false;
    bool ok = run_power_race(&race);
    bool closed = race.closed || close_port(&race.port);
    if (race.entered)
        CloseHandle(race.entered);
    if (race.release)
        CloseHandle(race.release);
    if (race.draining)
        CloseHandle(race.draining);
    bool ignored = !network_change_win_power_callback(race.context, NULL, NULL);
    bool clean = ignored && GetProcessHandleCount(process, &after) && after == before;
    puts(ok && closed && clean ? "in-flight and late power callback shutdown: PASS" :
                                 "in-flight and late power callback shutdown: FAIL");
    return ok && closed && clean;
}

static bool wait_for_redial(unsigned expected)
{
    ULONGLONG started = GetTickCount64();
    while (GetTickCount64() - started < WAKE_LIMIT_MS) {
        unsigned wakes = atomic_load_explicit(&redial_wakes, memory_order_relaxed);
        if (wakes >= expected)
            return wakes == expected;
        Sleep(1);
    }
    return false;
}

static bool restart_network_watch(void *original)
{
    void *old_context = network_change_win_power_context(original);
    /* Fail both stop and the cleanup retry in start. */
    network_change_win_fail_power_unregister(2);
    boot_mesh_route_network_stop();
    bool stopped = boot_mesh_route_network_acceptance_watch() == NULL;
    boot_mesh_route_network_start();
    void *current = boot_mesh_route_network_acceptance_watch();
    if (!stopped || !current || network_change_win_power_context(current) == old_context)
        return false;
    unsigned expected = redial_wakes + 1;
    if (network_change_win_power_callback(old_context, NULL, NULL))
        return false;
    network_change_win_inject(current, ZCL_NET_CHANGE_POWER_RESUME);
    return wait_for_redial(expected);
}

static bool exercise_failed_restart(void)
{
    DWORD before, after;
    HANDLE process = GetCurrentProcess();
    if (!GetProcessHandleCount(process, &before))
        return false;
    boot_mesh_route_network_start();
    void *original = boot_mesh_route_network_acceptance_watch();
    bool ok = original && restart_network_watch(original);
    network_change_win_fail_power_unregister(0);
    boot_mesh_route_network_stop();
    bool clean = GetProcessHandleCount(process, &after) && after == before;
    puts(ok && clean ? "restart after power unregister failure: PASS" :
                       "restart after power unregister failure: FAIL");
    return ok && clean;
}

static bool churn(unsigned cycles)
{
    for (unsigned i = 0; i < cycles; i++) {
        struct network_change_port port;
        if (!open_port(&port))
            return false;
        network_change_win_inject(port.self, network_burst);
        if (!close_port(&port))
            return false;
    }
    return true;
}

static bool isolate_temp(wchar_t path[MAX_PATH])
{
    wchar_t root[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, root);
    if (length == 0 || length >= MAX_PATH)
        return false;
    if (swprintf(path, MAX_PATH, L"%lsz23-network-change-%lu", root,
                 GetCurrentProcessId()) < 0 || !CreateDirectoryW(path, NULL))
        return false;
    if (SetEnvironmentVariableW(L"TEMP", path) && SetEnvironmentVariableW(L"TMP", path))
        return true;
    RemoveDirectoryW(path);
    return false;
}

static bool warm_subscriptions(HANDLE process, DWORD *probe1, DWORD *probe2, ULONGLONG *slowest)
{
    return exercise_subscription(slowest) && GetProcessHandleCount(process, probe1) &&
        churn(1) && GetProcessHandleCount(process, probe2);
}

int main(void)
{
    wchar_t temp[MAX_PATH];
    if (!isolate_temp(temp)) {
        fputs("could not isolate acceptance temp directory\n", stderr);
        return 1;
    }
    DWORD cold = 0, probe1 = 0, probe2 = 0, after = 0;
    ULONGLONG slowest = 0;
    HANDLE process = GetCurrentProcess();
    bool ok = GetProcessHandleCount(process, &cold) &&
        warm_subscriptions(process, &probe1, &probe2, &slowest) &&
        exercise_power_close() && exercise_failed_restart() &&
        churn(CHURN_CYCLES) && GetProcessHandleCount(process, &after);
    bool empty = RemoveDirectoryW(temp) != 0;
    bool passed = ok && probe1 == probe2 && after == probe2 && empty;
    printf("network_change_windows_acceptance: %s (handles cold=%lu probe1=%lu probe2=%lu "
           "after=%lu, handle delta = %ld, temp leftovers = %u, churn = %u, wake = %" PRIu64 " ms)\n",
           passed ? "PASS" : "FAIL", cold, probe1, probe2, after, (long)after - (long)probe2,
           empty ? 0u : 1u, (unsigned)CHURN_CYCLES, (uint64_t)slowest);
    return passed ? 0 : 1;
}

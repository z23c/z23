/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Subscribe to Windows IP Helper and suspend/resume notifications.
 */
#include "adapters/outbound/network/network_change.h"

#if defined(_WIN32)
#include "base/safe_alloc.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <powrprof.h>
#include <stdatomic.h>
#include <stdlib.h>

/* MinGW exposes the PowrProf entry points without the Windows SDK's
 * DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS typedef or callback flag. */
#ifndef DEVICE_NOTIFY_CALLBACK
#define DEVICE_NOTIFY_CALLBACK 2u
#endif
struct power_subscription {
    ULONG (CALLBACK *callback)(PVOID, ULONG, PVOID);
    PVOID context;
};

enum { CHANGE_BATCH_MS = 40, POWER_DRAIN_MS = 5000, EVENT_BITS = 8 };
static_assert(ATOMIC_INT_LOCK_FREE == 2 && ATOMIC_LLONG_LOCK_FREE == 2);

struct network_change_win {
    HANDLE wake;
    HANDLE worker;
    HANDLE mib[3];
    HPOWERNOTIFY power;
    struct power_subscription power_params;
    struct network_change_win *power_next;
    _Atomic uint32_t power_inflight;
    _Atomic bool stopping;
    _Atomic uint32_t pending_events;
    /* Publish the generation and its event mask in one atomic snapshot. */
    _Atomic uint64_t generation;
    _Atomic bool subscribed;
    network_change_fn on_change;
    void *ctx;
#ifdef ZCL_NETWORK_CHANGE_ACCEPTANCE
    _Atomic bool batch_processed;
#endif
};

/* Windows receives an opaque ID. A callback arriving after detach never
 * dereferences callback context, and an old ID cannot resolve to a new watch. */
static SRWLOCK power_lock = SRWLOCK_INIT;
static struct network_change_win *power_watches;
static uintptr_t power_last_id;

#ifdef ZCL_NETWORK_CHANGE_ACCEPTANCE
struct power_probe {
    HANDLE entered;
    HANDLE release;
    bool wake_live;
};
static unsigned power_unregister_failures;
static HANDLE power_drain_event;
static _Thread_local struct power_probe *power_probe;
#endif

static bool change_fail(struct network_change_error *error,
                        const char *operation, DWORD code)
{
    if (error)
        *error = (struct network_change_error){operation, code};
    return false;
}

static void change_signal(struct network_change_win *watch, uint32_t events)
{
    /* The handle stays live through native callback and worker shutdown. */
    if (atomic_fetch_or_explicit(&watch->pending_events, events, memory_order_relaxed) == 0)
        SetEvent(watch->wake);
}

static VOID CALLBACK change_interface(PVOID ctx, PMIB_IPINTERFACE_ROW row,
                                      MIB_NOTIFICATION_TYPE type)
{
    (void)row;
    if (type != MibInitialNotification)
        change_signal(ctx, ZCL_NET_CHANGE_INTERFACE);
}

static VOID CALLBACK change_route(PVOID ctx, PMIB_IPFORWARD_ROW2 row,
                                  MIB_NOTIFICATION_TYPE type)
{
    (void)row;
    if (type != MibInitialNotification)
        change_signal(ctx, ZCL_NET_CHANGE_ROUTE);
}

static VOID CALLBACK change_address(PVOID ctx, PMIB_UNICASTIPADDRESS_ROW row,
                                    MIB_NOTIFICATION_TYPE type)
{
    (void)row;
    if (type != MibInitialNotification)
        change_signal(ctx, ZCL_NET_CHANGE_ADDRESS);
}

static bool power_attach(struct network_change_win *watch,
                         ULONG (CALLBACK *callback)(PVOID, ULONG, PVOID))
{
    AcquireSRWLockExclusive(&power_lock);
    bool available = power_last_id < UINTPTR_MAX;
    if (available) {
        watch->power_params = (struct power_subscription){callback, (PVOID)++power_last_id};
        watch->power_next = power_watches;
        power_watches = watch;
    }
    ReleaseSRWLockExclusive(&power_lock);
    return available;
}

static void power_detach(struct network_change_win *watch)
{
    AcquireSRWLockExclusive(&power_lock);
    struct network_change_win **link = &power_watches;
    while (*link && *link != watch)
        link = &(*link)->power_next;
    if (*link)
        *link = watch->power_next;
    ReleaseSRWLockExclusive(&power_lock);
}

static struct network_change_win *power_acquire(PVOID ctx)
{
    AcquireSRWLockShared(&power_lock);
    struct network_change_win *watch = power_watches;
    while (watch && watch->power_params.context != ctx)
        watch = watch->power_next;
    /* Detach takes the exclusive lock, so every admitted callback is counted. */
    if (watch)
        atomic_fetch_add_explicit(&watch->power_inflight, 1, memory_order_relaxed);
    ReleaseSRWLockShared(&power_lock);
    return watch;
}

static ULONG CALLBACK change_power(PVOID ctx, ULONG type, PVOID setting)
{
    (void)setting;
    /* Windows can also send a later user-interaction event for this resume. */
    uint32_t events = type == PBT_APMSUSPEND ? ZCL_NET_CHANGE_POWER_SUSPEND :
                      type == PBT_APMRESUMEAUTOMATIC ? ZCL_NET_CHANGE_POWER_RESUME : 0;
    if (!events)
        return ERROR_SUCCESS;
    struct network_change_win *watch = power_acquire(ctx);
    if (!watch)
        return ERROR_SUCCESS;
    if (!atomic_load_explicit(&watch->stopping, memory_order_acquire)) {
#ifdef ZCL_NETWORK_CHANGE_ACCEPTANCE
        if (power_probe) {
            if (power_probe->entered) {
                SetEvent(power_probe->entered);
                WaitForSingleObject(power_probe->release, INFINITE);
            }
            DWORD flags;
            power_probe->wake_live = GetHandleInformation(watch->wake, &flags) != 0;
        }
#endif
        change_signal(watch, events);
    }
    /* This release is the callback's last access to the watch. */
    atomic_fetch_sub_explicit(&watch->power_inflight, 1, memory_order_acq_rel);
    return ERROR_SUCCESS;
}

static void change_publish(struct network_change_win *watch)
{
    uint32_t events = atomic_exchange_explicit(&watch->pending_events, 0,
                                               memory_order_relaxed);
    if (!events)
        return;
    uint64_t previous = atomic_load_explicit(&watch->generation, memory_order_relaxed);
    uint64_t generation = (previous >> EVENT_BITS) + 1;
    atomic_store_explicit(&watch->generation, (generation << EVENT_BITS) | events,
                          memory_order_release);
}

static void change_deliver(struct network_change_win *watch, uint64_t *delivered)
{
    if (!atomic_load_explicit(&watch->subscribed, memory_order_acquire))
        return;
    uint64_t value = atomic_load_explicit(&watch->generation, memory_order_relaxed);
    uint64_t generation = value >> EVENT_BITS;
    if (generation == *delivered)
        return;
    *delivered = generation;
    watch->on_change(generation, (uint32_t)(value & UINT8_MAX), watch->ctx);
}

static DWORD WINAPI change_worker(LPVOID ctx)
{
    struct network_change_win *watch = ctx;
    uint64_t delivered = 0;
    while (WaitForSingleObject(watch->wake, INFINITE) == WAIT_OBJECT_0) {
        if (atomic_load_explicit(&watch->stopping, memory_order_acquire))
            break;
        change_deliver(watch, &delivered);
        if (!atomic_load_explicit(&watch->pending_events, memory_order_relaxed))
            continue;
        /* Fixed window from the first wake bounds delay during a storm. */
        Sleep(CHANGE_BATCH_MS);
        if (atomic_load_explicit(&watch->stopping, memory_order_acquire))
            break;
        change_publish(watch);
        change_deliver(watch, &delivered);
#ifdef ZCL_NETWORK_CHANGE_ACCEPTANCE
        atomic_store_explicit(&watch->batch_processed, true, memory_order_release);
#endif
    }
    return 0;
}

static DWORD power_unregister(HPOWERNOTIFY power)
{
#ifdef ZCL_NETWORK_CHANGE_ACCEPTANCE
    if (power_unregister_failures) {
        power_unregister_failures--;
        return ERROR_GEN_FAILURE;
    }
#endif
    return PowerUnregisterSuspendResumeNotification(power);
}

static bool change_unregister(struct network_change_win *watch,
                              struct network_change_error *error)
{
    bool ok = true;
    for (size_t i = 0; i < sizeof(watch->mib) / sizeof(watch->mib[0]); i++) {
        if (!watch->mib[i])
            continue;
        DWORD code = CancelMibChangeNotify2(watch->mib[i]);
        if (code == ERROR_SUCCESS)
            watch->mib[i] = NULL;
        else if (ok)
            ok = change_fail(error, "CancelMibChangeNotify2", code);
    }
    if (watch->power) {
        DWORD code = power_unregister(watch->power);
        if (code == ERROR_SUCCESS)
            watch->power = NULL;
        else if (ok)
            ok = change_fail(error, "PowerUnregisterSuspendResumeNotification", code);
    }
    return ok;
}

static bool power_drain(struct network_change_win *watch, struct network_change_error *error)
{
    ULONGLONG started = GetTickCount64();
#ifdef ZCL_NETWORK_CHANGE_ACCEPTANCE
    if (power_drain_event)
        SetEvent(power_drain_event);
#endif
    while (atomic_load_explicit(&watch->power_inflight, memory_order_acquire)) {
        if (GetTickCount64() - started >= POWER_DRAIN_MS)
            return change_fail(error, "drain suspend/resume callbacks", WAIT_TIMEOUT);
        Sleep(1);
    }
    return true;
}

static bool change_close(void **self, struct network_change_error *error)
{
    struct network_change_win *watch = *self;
    if (error)
        *error = (struct network_change_error){0};
    if (!watch)
        return true;
    atomic_store_explicit(&watch->stopping, true, memory_order_release);
    power_detach(watch);
    /* Unregister outside all locks. Admitted callbacks can still signal wake. */
    bool unregistered = change_unregister(watch, error);
    if (watch->worker) {
        SetEvent(watch->wake);
        if (WaitForSingleObject(watch->worker, INFINITE) != WAIT_OBJECT_0)
            return change_fail(error, "join network change worker", GetLastError());
        if (!CloseHandle(watch->worker))
            return change_fail(error, "close network change worker", GetLastError());
        watch->worker = NULL;
    }
    if (!power_drain(watch, unregistered ? error : NULL) || !unregistered)
        return false;
    if (watch->wake && !CloseHandle(watch->wake))
        return change_fail(error, "close network change wake event", GetLastError());
    free(watch);
    *self = NULL;
    return true;
}

static bool change_register(struct network_change_win *watch,
                            struct network_change_error *error)
{
    DWORD code = NotifyIpInterfaceChange(AF_UNSPEC, change_interface, watch, FALSE,
                                         &watch->mib[0]);
    if (code != ERROR_SUCCESS)
        return change_fail(error, "NotifyIpInterfaceChange", code);
    code = NotifyRouteChange2(AF_UNSPEC, change_route, watch, FALSE, &watch->mib[1]);
    if (code != ERROR_SUCCESS)
        return change_fail(error, "NotifyRouteChange2", code);
    code = NotifyUnicastIpAddressChange(AF_UNSPEC, change_address, watch, FALSE,
                                        &watch->mib[2]);
    if (code != ERROR_SUCCESS)
        return change_fail(error, "NotifyUnicastIpAddressChange", code);
    if (!power_attach(watch, change_power))
        return change_fail(error, "allocate suspend/resume callback ID", ERROR_NO_MORE_ITEMS);
    code = PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK,
            &watch->power_params, &watch->power);
    if (code != ERROR_SUCCESS)
        return change_fail(error, "PowerRegisterSuspendResumeNotification", code);
    return true;
}

static bool change_start(struct network_change_win *watch,
                         struct network_change_error *error)
{
    watch->wake = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!watch->wake)
        return change_fail(error, "CreateEventW (network change)", GetLastError());
    if (!change_register(watch, error))
        return false;
    DWORD worker_id;
    watch->worker = CreateThread(NULL, 0, change_worker, watch, 0, &worker_id);
    if (!watch->worker)
        return change_fail(error, "CreateThread (network change)", GetLastError());
    return true;
}

static bool change_open(void **self, network_change_fn on_change, void *ctx,
                        struct network_change_error *error)
{
    if (*self)
        return change_fail(error, "network change port already open", ERROR_ALREADY_EXISTS);
    struct network_change_win *watch = zcl_calloc(1, sizeof(*watch), "network change");
    if (!watch)
        return change_fail(error, "allocate network change port", ERROR_OUTOFMEMORY);
    atomic_init(&watch->stopping, false);
    atomic_init(&watch->power_inflight, 0);
    watch->on_change = on_change;
    watch->ctx = ctx;
    atomic_init(&watch->subscribed, on_change != NULL);
    atomic_init(&watch->pending_events, 0);
    atomic_init(&watch->generation, 0);
#ifdef ZCL_NETWORK_CHANGE_ACCEPTANCE
    atomic_init(&watch->batch_processed, false);
#endif
    *self = watch;
    if (change_start(watch, error)) {
        if (error)
            *error = (struct network_change_error){0};
        return true;
    }
    struct network_change_error cleanup;
    if (!change_close(self, &cleanup))
        return change_fail(error, cleanup.operation, cleanup.native_code);
    return false;
}

static struct network_change_snapshot change_poll(void *self)
{
    struct network_change_win *watch = self;
    uint64_t value = atomic_load_explicit(&watch->generation, memory_order_acquire);
    return (struct network_change_snapshot){
        .generation = value >> EVENT_BITS,
        .events = (uint32_t)(value & UINT8_MAX),
    };
}

static bool change_subscribe(void *self, network_change_fn on_change, void *ctx)
{
    struct network_change_win *watch = self;
    if (!on_change || atomic_load_explicit(&watch->subscribed, memory_order_relaxed) ||
        atomic_load_explicit(&watch->stopping, memory_order_acquire))
        return false;
    watch->on_change = on_change;
    watch->ctx = ctx;
    atomic_store_explicit(&watch->subscribed, true, memory_order_release);
    SetEvent(watch->wake);
    return true;
}

#ifdef ZCL_NETWORK_CHANGE_ACCEPTANCE
bool network_change_win_batch_processed(void *self)
{
    struct network_change_win *watch = self;
    return atomic_load_explicit(&watch->batch_processed, memory_order_acquire);
}

void *network_change_win_power_context(void *self)
{
    struct network_change_win *watch = self;
    return watch->power_params.context;
}

bool network_change_win_power_callback(void *context, void *entered, void *release)
{
    struct power_probe probe = {.entered = entered, .release = release};
    power_probe = &probe;
    change_power(context, PBT_APMRESUMEAUTOMATIC, NULL);
    power_probe = NULL;
    return probe.wake_live;
}

void network_change_win_power_drain_event(void *event)
{
    power_drain_event = event;
}

void network_change_win_fail_power_unregister(unsigned attempts)
{
    power_unregister_failures = attempts;
}

void network_change_win_inject(void *self, uint32_t events)
{
    if (events & ZCL_NET_CHANGE_INTERFACE)
        change_interface(self, NULL, MibParameterNotification);
    if (events & ZCL_NET_CHANGE_ROUTE)
        change_route(self, NULL, MibAddInstance);
    if (events & ZCL_NET_CHANGE_ADDRESS)
        change_address(self, NULL, MibDeleteInstance);
    if (events & ZCL_NET_CHANGE_POWER_SUSPEND)
        change_power(network_change_win_power_context(self), PBT_APMSUSPEND, NULL);
    if (events & ZCL_NET_CHANGE_POWER_RESUME)
        change_power(network_change_win_power_context(self), PBT_APMRESUMEAUTOMATIC, NULL);
}
#endif
#endif

struct network_change_port network_change_default(void)
{
#if defined(_WIN32)
    return (struct network_change_port){
        .open = change_open,
        .close = change_close,
        .poll_generation = change_poll,
        .subscribe = change_subscribe,
    };
#else
    return (struct network_change_port){0};
#endif
}

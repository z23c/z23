/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Own and configure a native Windows Wintun interface.
 */
#if defined(_WIN32)
#include "mesh_tun_device_internal.h"

#include "base/safe_alloc.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define WINTUN_RING_CAPACITY_MIN 0x20000u
#define WINTUN_RING_CAPACITY_DEFAULT (8u * 1024u * 1024u)
#define WINTUN_RING_CAPACITY_MAX 0x4000000u

static bool wintun_ring_capacity_valid(uint32_t bytes)
{
    return bytes >= WINTUN_RING_CAPACITY_MIN && bytes <= WINTUN_RING_CAPACITY_MAX &&
           (bytes & (bytes - 1u)) == 0;
}

struct wintun_adapter;
struct wintun_session;
typedef struct wintun_adapter *wintun_adapter_handle;
typedef struct wintun_session *wintun_session_handle;
typedef wintun_adapter_handle (WINAPI *wintun_create_fn)(LPCWSTR, LPCWSTR, const GUID *);
typedef wintun_adapter_handle (WINAPI *wintun_open_fn)(LPCWSTR);
typedef void (WINAPI *wintun_close_fn)(wintun_adapter_handle);
typedef void (WINAPI *wintun_luid_fn)(wintun_adapter_handle, NET_LUID *);
typedef wintun_session_handle (WINAPI *wintun_start_fn)(wintun_adapter_handle, DWORD);
typedef void (WINAPI *wintun_end_fn)(wintun_session_handle);
typedef HANDLE (WINAPI *wintun_event_fn)(wintun_session_handle);
typedef BYTE *(WINAPI *wintun_receive_fn)(wintun_session_handle, DWORD *);
typedef void (WINAPI *wintun_release_fn)(wintun_session_handle, const BYTE *);
typedef BYTE *(WINAPI *wintun_allocate_fn)(wintun_session_handle, DWORD);
typedef void (WINAPI *wintun_send_fn)(wintun_session_handle, const BYTE *);

struct mesh_tun_wintun {
    HMODULE library;
    wintun_adapter_handle adapter;
    wintun_session_handle session;
    HANDLE stop;
    HANDLE readable; /* Borrowed from the session. */
    NET_LUID luid;
    bool configured;
    wintun_create_fn create_adapter;
    wintun_open_fn open_adapter;
    wintun_close_fn close_adapter;
    wintun_luid_fn adapter_luid;
    wintun_start_fn start_session;
    wintun_end_fn end_session;
    wintun_event_fn read_event;
    wintun_receive_fn receive_packet;
    wintun_release_fn release_packet;
    wintun_allocate_fn allocate_packet;
    wintun_send_fn send_packet;
};

#define WINTUN_RESOLVE(field, type, symbol) \
    device->field = (type)(void (*)(void))GetProcAddress(device->library, symbol); \
    if (!device->field) \
        return mesh_tun_fail(error, "resolve " symbol, GetLastError())

static enum mesh_tun_status wintun_resolve(struct mesh_tun_wintun *device,
                                           struct mesh_tun_error *error)
{
    WINTUN_RESOLVE(create_adapter, wintun_create_fn, "WintunCreateAdapter");
    WINTUN_RESOLVE(open_adapter, wintun_open_fn, "WintunOpenAdapter");
    WINTUN_RESOLVE(close_adapter, wintun_close_fn, "WintunCloseAdapter");
    WINTUN_RESOLVE(adapter_luid, wintun_luid_fn, "WintunGetAdapterLUID");
    WINTUN_RESOLVE(start_session, wintun_start_fn, "WintunStartSession");
    WINTUN_RESOLVE(end_session, wintun_end_fn, "WintunEndSession");
    WINTUN_RESOLVE(read_event, wintun_event_fn, "WintunGetReadWaitEvent");
    WINTUN_RESOLVE(receive_packet, wintun_receive_fn, "WintunReceivePacket");
    WINTUN_RESOLVE(release_packet, wintun_release_fn, "WintunReleaseReceivePacket");
    WINTUN_RESOLVE(allocate_packet, wintun_allocate_fn, "WintunAllocateSendPacket");
    WINTUN_RESOLVE(send_packet, wintun_send_fn, "WintunSendPacket");
    return MESH_TUN_OK;
}
#undef WINTUN_RESOLVE

static void wintun_reset(void *self)
{
    struct mesh_tun_wintun *device = self;
    /* Ending the session also invalidates its borrowed readable event. */
    if (device->session)
        device->end_session(device->session);
    if (device->adapter)
        device->close_adapter(device->adapter);
    if (device->stop)
        CloseHandle(device->stop);
    if (device->library)
        FreeLibrary(device->library);
    *device = (struct mesh_tun_wintun){0};
}

static void wintun_close(void **self)
{
    if (self && *self) {
        wintun_reset(*self);
        free(*self);
        *self = NULL;
    }
}

static enum mesh_tun_status wintun_create(struct mesh_tun_wintun *device,
                                          struct mesh_tun_error *error)
{
    const uint32_t capacity = WINTUN_RING_CAPACITY_DEFAULT;
    if (!wintun_ring_capacity_valid(capacity))
        return mesh_tun_fail(error, "invalid Wintun ring capacity", ERROR_INVALID_PARAMETER);

    /* Each handle owns a fresh adapter. Closing it also removes its routes
     * and addresses. Never adopt or reconfigure an existing adapter. */
    uint32_t nonce[4];
    NTSTATUS random_status = BCryptGenRandom(NULL, (PUCHAR)nonce, sizeof(nonce),
                                              BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (random_status != 0)
        return mesh_tun_fail(error, "generate unique Wintun adapter name",
                             (unsigned long)random_status);
    wchar_t name[48];
    int length = swprintf(name, sizeof(name) / sizeof(*name),
                          L"Z23-%08lx%08lx%08lx%08lx", (unsigned long)nonce[0],
                          (unsigned long)nonce[1], (unsigned long)nonce[2],
                          (unsigned long)nonce[3]);
    if (length < 0)
        return mesh_tun_fail(error, "format Wintun adapter name", ERROR_INVALID_DATA);
    device->adapter = device->create_adapter(name, L"Z23", NULL);
    if (!device->adapter)
        return mesh_tun_fail(error, "WintunCreateAdapter (requires elevation)",
                             GetLastError());
    device->adapter_luid(device->adapter, &device->luid);
    device->session = device->start_session(device->adapter, capacity);
    if (!device->session)
        return mesh_tun_fail(error, "WintunStartSession", GetLastError());
    device->readable = device->read_event(device->session);
    if (!device->readable)
        return mesh_tun_fail(error, "WintunGetReadWaitEvent", GetLastError());
    device->stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!device->stop)
        return mesh_tun_fail(error, "create Wintun stop event", GetLastError());
    return MESH_TUN_OK;
}

static enum mesh_tun_status wintun_open(void **self, struct mesh_tun_error *error)
{
    if (!self)
        return mesh_tun_fail(error, "open Wintun device (invalid output slot)",
                             ERROR_INVALID_PARAMETER);
    if (*self)
        return mesh_tun_fail(error, "Wintun device already open", ERROR_ALREADY_EXISTS);
    struct mesh_tun_wintun *device = zcl_calloc(1, sizeof(*device), "Wintun device");
    if (!device)
        return mesh_tun_fail(error, "allocate Wintun device", ERROR_OUTOFMEMORY);
    *self = device;
    device->library = LoadLibraryExW(L"wintun.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    enum mesh_tun_status status = device->library
        ? wintun_resolve(device, error)
        : mesh_tun_fail(error, "load wintun.dll from System32", GetLastError());
    if (status == MESH_TUN_OK)
        status = wintun_create(device, error);
    if (status != MESH_TUN_OK)
        wintun_close(self);
    else if (error)
        *error = (struct mesh_tun_error){0};
    return status;
}

static enum mesh_tun_conflict wintun_route_conflict(const MIB_IPFORWARD_ROW2 *row,
                                                    const struct mesh_tun_l3 *config)
{
    const SOCKADDR_INET *address = &row->DestinationPrefix.Prefix;
    unsigned bits = row->DestinationPrefix.PrefixLength;
    if (bits == 0)
        return MESH_TUN_CONFLICT_CLEAR;
    if (address->si_family == AF_INET && bits <= 32) {
        if (mesh_tun_prefix_overlap((const uint8_t *)&address->Ipv4.sin_addr, bits,
                                    config->ipv4, config->ipv4_prefix))
            return MESH_TUN_CONFLICT_OVERLAP;
        return MESH_TUN_CONFLICT_CLEAR;
    }
    if (address->si_family == AF_INET6 && bits <= 128) {
        if (config->enable_ipv6 &&
            mesh_tun_prefix_overlap((const uint8_t *)&address->Ipv6.sin6_addr, bits,
                                    config->ipv6, config->ipv6_prefix))
            return MESH_TUN_CONFLICT_OVERLAP;
        return MESH_TUN_CONFLICT_CLEAR;
    }
    return MESH_TUN_CONFLICT_UNCERTAIN;
}

static enum mesh_tun_conflict wintun_inspect(void *self, const struct mesh_tun_l3 *config,
                                            struct mesh_tun_error *error)
{
    const struct mesh_tun_wintun *device = self;
    if (error)
        *error = (struct mesh_tun_error){0};
    if (!device || !device->session || !mesh_tun_l3_valid(config)) {
        mesh_tun_fail(error, "inspect Wintun routes (invalid device or L3 configuration)",
                      ERROR_INVALID_PARAMETER);
        return MESH_TUN_CONFLICT_UNCERTAIN;
    }
    MIB_IPFORWARD_TABLE2 *routes = NULL;
    DWORD status = GetIpForwardTable2(AF_UNSPEC, &routes);
    if (status != NO_ERROR || !routes) {
        mesh_tun_fail(error, "GetIpForwardTable2", status);
        return MESH_TUN_CONFLICT_UNCERTAIN;
    }
    enum mesh_tun_conflict conflict = MESH_TUN_CONFLICT_CLEAR;
    for (ULONG i = 0; i < routes->NumEntries && conflict == MESH_TUN_CONFLICT_CLEAR; ++i) {
        const MIB_IPFORWARD_ROW2 *row = &routes->Table[i];
        if (row->InterfaceLuid.Value != device->luid.Value)
            conflict = wintun_route_conflict(row, config);
    }
    FreeMibTable(routes);
    if (conflict != MESH_TUN_CONFLICT_CLEAR)
        mesh_tun_fail(error, "Wintun route overlap or invalid route prefix", ERROR_INVALID_DATA);
    return conflict;
}

static DWORD wintun_dad_wait_slice_ms(ULONGLONG elapsed_ms)
{
    if (elapsed_ms >= 5000u)
        return 0;
    ULONGLONG remaining = 5000u - elapsed_ms;
    return remaining < 10u ? (DWORD)remaining : 10u;
}

static DWORD wintun_wait_address(MIB_UNICASTIPADDRESS_ROW *row)
{
    const ULONGLONG start = GetTickCount64();
    for (;;) {
        DWORD status = GetUnicastIpAddressEntry(row);
        if (status != NO_ERROR)
            return status;
        if (row->DadState == IpDadStatePreferred)
            return NO_ERROR;
        if (row->DadState != IpDadStateTentative)
            return ERROR_ADDRESS_ALREADY_ASSOCIATED;
        DWORD pause = wintun_dad_wait_slice_ms(GetTickCount64() - start);
        if (pause == 0)
            return ERROR_TIMEOUT;
        Sleep(pause);
    }
}

static void wintun_prepare_interface_row(MIB_IPINTERFACE_ROW *iface,
                                         const struct mesh_tun_l3 *config, bool ipv6)
{
    iface->NlMtu = config->mtu;
    /* The L3 tunnel has no link-layer neighbors for DAD or router discovery. */
    iface->DadTransmits = 0;
    iface->RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    iface->UseAutomaticMetric = FALSE;
    iface->Metric = 0;
    /* GetIpInterfaceEntry may report an automatic IPv4 site prefix. */
    if (!ipv6)
        iface->SitePrefixLength = 0;
}

#ifdef ZCL_TESTING
void mesh_tun_wintun_prepare_interface_row_for_test(MIB_IPINTERFACE_ROW *iface,
                                                        const struct mesh_tun_l3 *config, bool ipv6)
{
    wintun_prepare_interface_row(iface, config, ipv6);
}

bool mesh_tun_wintun_ring_capacity_valid_for_test(uint32_t bytes)
{
    return wintun_ring_capacity_valid(bytes);
}

DWORD mesh_tun_wintun_dad_wait_slice_ms_for_test(ULONGLONG elapsed_ms)
{
    return wintun_dad_wait_slice_ms(elapsed_ms);
}
#endif

static bool wintun_apply_family(void *self, const struct mesh_tun_l3 *config, bool ipv6,
                                struct mesh_tun_error *error)
{
    const struct mesh_tun_wintun *device = self;
    MIB_IPINTERFACE_ROW iface;
    InitializeIpInterfaceEntry(&iface);
    iface.InterfaceLuid = device->luid;
    iface.Family = ipv6 ? AF_INET6 : AF_INET;
    DWORD status = GetIpInterfaceEntry(&iface);
    if (status == NO_ERROR) {
        wintun_prepare_interface_row(&iface, config, ipv6);
        status = SetIpInterfaceEntry(&iface);
    }
    if (status != NO_ERROR) {
        mesh_tun_fail(error, "configure Wintun IP interface", status);
        return false;
    }
    MIB_UNICASTIPADDRESS_ROW address;
    InitializeUnicastIpAddressEntry(&address);
    address.InterfaceLuid = device->luid;
    address.Address.si_family = iface.Family;
    address.OnLinkPrefixLength = ipv6 ? config->ipv6_prefix : config->ipv4_prefix;
    if (ipv6)
        memcpy(&address.Address.Ipv6.sin6_addr, config->ipv6, sizeof(config->ipv6));
    else
        memcpy(&address.Address.Ipv4.sin_addr, config->ipv4, sizeof(config->ipv4));
    status = CreateUnicastIpAddressEntry(&address);
    if (status == NO_ERROR)
        status = wintun_wait_address(&address);
    if (status == NO_ERROR)
        return true;
    mesh_tun_fail(error, "configure Wintun address or complete duplicate address detection", status);
    return false;
}

static bool wintun_finish(void *self, const struct mesh_tun_l3 *config,
                          struct mesh_tun_error *error)
{
    (void)config;
    struct mesh_tun_wintun *device = self;
    MIB_IF_ROW2 iface = {.InterfaceLuid = device->luid};
    DWORD status = GetIfEntry2(&iface);
    if (status == NO_ERROR && iface.OperStatus == IfOperStatusUp) {
        device->configured = true;
        return true;
    }
    mesh_tun_fail(error, "verify Wintun link is up", status ? status : ERROR_NOT_READY);
    return false;
}

static struct mesh_tun_l3_result wintun_configure(void *self, const struct mesh_tun_l3 *config,
                                                  struct mesh_tun_error *error)
{
    const struct mesh_tun_wintun *device = self;
    static const struct mesh_tun_l3_ops ops = {
        wintun_inspect, wintun_apply_family, wintun_finish, wintun_reset
    };
    return mesh_tun_apply_l3(self, device && device->configured, config, error, &ops);
}

static enum mesh_tun_status wintun_read(void *self, uint8_t *packet,
                                       size_t capacity, size_t *length)
{
    const struct mesh_tun_wintun *device = self;
    if (!length)
        return MESH_TUN_BAD_FRAME;
    *length = 0;
    if (!device || !device->session)
        return MESH_TUN_CLOSED;
    if (!packet)
        return MESH_TUN_BAD_FRAME;
    DWORD size;
    BYTE *received = device->receive_packet(device->session, &size);
    if (!received) {
        DWORD code = GetLastError();
        if (code == ERROR_NO_MORE_ITEMS)
            return MESH_TUN_AGAIN;
        return code == ERROR_HANDLE_EOF ? MESH_TUN_CLOSED : MESH_TUN_ERROR;
    }
    bool valid = size <= capacity && mesh_tun_packet_version(received, size);
    if (valid) {
        memcpy(packet, received, size);
        *length = size;
    }
    device->release_packet(device->session, received);
    return valid ? MESH_TUN_OK : MESH_TUN_BAD_FRAME;
}

static enum mesh_tun_status wintun_write(void *self, const uint8_t *packet, size_t length)
{
    const struct mesh_tun_wintun *device = self;
    if (!device || !device->session)
        return MESH_TUN_CLOSED;
    if (!packet || length == 0 || length > MESH_TUN_PACKET_MAX)
        return MESH_TUN_BAD_FRAME;
    if (!mesh_tun_packet_version(packet, length))
        return MESH_TUN_BAD_FRAME;
    BYTE *send = device->allocate_packet(device->session, (DWORD)length);
    if (!send) {
        DWORD code = GetLastError();
        if (code == ERROR_BUFFER_OVERFLOW)
            return MESH_TUN_AGAIN;
        return code == ERROR_HANDLE_EOF ? MESH_TUN_CLOSED : MESH_TUN_ERROR;
    }
    memcpy(send, packet, length);
    device->send_packet(device->session, send);
    return MESH_TUN_OK;
}

static enum mesh_tun_status wintun_wait(void *self)
{
    const struct mesh_tun_wintun *device = self;
    if (!device || !device->session)
        return MESH_TUN_CLOSED;
    /* A manual-reset stop has priority when both handles are signaled. */
    HANDLE events[] = {device->stop, device->readable};
    DWORD result = WaitForMultipleObjects(2, events, FALSE, INFINITE);
    if (result == WAIT_OBJECT_0)
        return MESH_TUN_STOPPED;
    if (result == WAIT_OBJECT_0 + 1u)
        return MESH_TUN_OK;
    return MESH_TUN_ERROR;
}

static enum mesh_tun_status wintun_wake(void *self)
{
    const struct mesh_tun_wintun *device = self;
    if (!device || !device->stop)
        return MESH_TUN_CLOSED;
    return SetEvent(device->stop) ? MESH_TUN_OK : MESH_TUN_ERROR;
}

struct mesh_tun_device_port mesh_tun_wintun_device(void)
{
    return (struct mesh_tun_device_port){
        .open = wintun_open, .close = wintun_close,
        .configure_l3 = wintun_configure, .inspect_conflicts = wintun_inspect,
        .read_packet = wintun_read, .write_packet = wintun_write,
        .wait_ready = wintun_wait, .wake = wintun_wake
    };
}
#else
typedef int mesh_tun_wintun_nonempty_translation_unit;
#endif

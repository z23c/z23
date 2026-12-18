/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Own and configure a native Darwin utun interface.
 */
#if defined(__APPLE__)
#include "mesh_tun_device_internal.h"

#include "base/safe_alloc.h"
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <netinet6/in6_var.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>


static void utun_reset(void *self)
{
    struct mesh_tun_utun *device = self;
    /* Closing the control socket detaches this interface and its routes. */
    if (device->fd >= 0)
        close(device->fd);
    if (device->stop[0] >= 0)
        close(device->stop[0]);
    if (device->stop[1] >= 0)
        close(device->stop[1]);
    device->fd = -1;
    device->stop[0] = -1;
    device->stop[1] = -1;
    device->if_index = 0;
    device->name[0] = '\0';
    device->configured = false;
}

static void utun_close(void **self)
{
    if (*self) {
        utun_reset(*self);
        free(*self);
        *self = NULL;
    }
}

void mesh_tun_utun_raise_socket_buffer(int fd, int option,
    int (*get_option)(int, int, int, void *, socklen_t *),
    int (*set_option)(int, int, int, const void *, socklen_t))
{
    int current = 0;
    socklen_t size = sizeof(current);
    if (get_option(fd, SOL_SOCKET, option, &current, &size) != 0 ||
        size != sizeof(current) || current < 0)
        return;

    for (int target = 4 * 1024 * 1024; target >= 512 * 1024 && target > current;
         target /= 2) {
        if (set_option(fd, SOL_SOCKET, option, &target, sizeof(target)) == 0)
            return;
    }
}

static enum mesh_tun_status utun_connect(struct mesh_tun_utun *device,
                                         struct mesh_tun_error *error)
{
    device->fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (device->fd < 0)
        return mesh_tun_fail(error, "open utun control socket", errno);
    if (!mesh_tun_posix_set_fd_flags(device->fd))
        return mesh_tun_fail(error, "set utun socket flags", errno);
    struct ctl_info control = {.ctl_name = UTUN_CONTROL_NAME};
    if (ioctl(device->fd, CTLIOCGINFO, &control) < 0)
        return mesh_tun_fail(error, "resolve utun control", errno);
    struct sockaddr_ctl address = {
        .sc_len = sizeof(address), .sc_family = AF_SYSTEM,
        .ss_sysaddr = AF_SYS_CONTROL, .sc_id = control.ctl_id
    };
    /* Unit zero asks the kernel for a fresh interface. */
    if (connect(device->fd, (const struct sockaddr *)&address, sizeof(address)) < 0)
        return mesh_tun_fail(error, "connect utun control (requires privilege)", errno);
    /* The kernel control sets its defaults during connect. */
    mesh_tun_utun_raise_socket_buffer(device->fd, SO_RCVBUF, getsockopt, setsockopt);
    mesh_tun_utun_raise_socket_buffer(device->fd, SO_SNDBUF, getsockopt, setsockopt);
    socklen_t name_length = sizeof(device->name);
    if (getsockopt(device->fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME,
                   device->name, &name_length) < 0)
        return mesh_tun_fail(error, "read utun interface name", errno);
    if (name_length == 0 || !memchr(device->name, '\0', sizeof(device->name)) ||
        strncmp(device->name, "utun", 4) != 0)
        return mesh_tun_fail(error, "invalid utun interface name", EINVAL);
    device->if_index = if_nametoindex(device->name);
    if (device->if_index == 0)
        return mesh_tun_fail(error, "resolve utun interface index", errno);
    if (!mesh_tun_posix_open_stop_pipe(device->stop))
        return mesh_tun_fail(error, "create utun stop pipe", errno);
    return MESH_TUN_OK;
}

static enum mesh_tun_status utun_open(void **self, struct mesh_tun_error *error)
{
    if (*self)
        return mesh_tun_fail(error, "utun device already open", EALREADY);
    struct mesh_tun_utun *device = zcl_calloc(1, sizeof(*device), "utun device");
    if (!device)
        return mesh_tun_fail(error, "allocate utun device", ENOMEM);
    device->fd = -1;
    device->stop[0] = -1;
    device->stop[1] = -1;
    *self = device;
    enum mesh_tun_status status = utun_connect(device, error);
    if (status != MESH_TUN_OK)
        utun_close(self);
    else if (error)
        *error = (struct mesh_tun_error){0};
    return status;
}

static enum mesh_tun_conflict utun_inspect(void *self, const struct mesh_tun_l3 *config,
                                          struct mesh_tun_error *error)
{
    const struct mesh_tun_utun *device = self;
    if (error)
        *error = (struct mesh_tun_error){0};
    if (!device || device->fd < 0 || !mesh_tun_l3_valid(config)) {
        mesh_tun_fail(error, "inspect utun routes (invalid device or L3 configuration)", EINVAL);
        return MESH_TUN_CONFLICT_UNCERTAIN;
    }
    return mesh_tun_utun_inspect_routes(device->if_index, config, error);
}

static bool utun_run(char *const args[], const char *operation, struct mesh_tun_error *error)
{
    char locale[] = "LC_ALL=C";
    char *environment[] = {locale, NULL};
    pid_t child;
    int status = posix_spawn(&child, args[0], NULL, NULL, args, environment);
    if (status != 0) {
        mesh_tun_fail(error, operation, status);
        return false;
    }
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0)
        return true;
    mesh_tun_fail(error, operation, waited < 0 ? errno : status);
    return false;
}

static bool utun_add_route(struct mesh_tun_utun *device, const struct mesh_tun_l3 *config,
                           bool ipv6, struct mesh_tun_error *error)
{
    unsigned prefix = ipv6 ? config->ipv6_prefix : config->ipv4_prefix;
    size_t size = ipv6 ? sizeof(config->ipv6) : sizeof(config->ipv4);
    if (prefix == size * 8u)
        return true; /* ifconfig already installed the address's host route. */
    uint8_t network[sizeof(config->ipv6)];
    mesh_tun_prefix_address(network, ipv6 ? config->ipv6 : config->ipv4, size, prefix);
    char address[INET6_ADDRSTRLEN];
    if (!inet_ntop(ipv6 ? AF_INET6 : AF_INET, network, address, sizeof(address))) {
        mesh_tun_fail(error, "format utun route address", errno);
        return false;
    }
    char cidr[INET6_ADDRSTRLEN + sizeof("/128")];
    int length = snprintf(cidr, sizeof(cidr), "%s/%u", address, prefix);
    if (length < 0 || (size_t)length >= sizeof(cidr)) {
        mesh_tun_fail(error, "format utun route prefix", EINVAL);
        return false;
    }
    char *args[] = {"/sbin/route", "-n", "add", ipv6 ? "-inet6" : "-inet",
                    "-net", cidr, "-interface", device->name, NULL};
    /* Some Darwin route versions print kernel errors and still exit zero. */
    return utun_run(args, "add utun interface route", error) &&
           mesh_tun_utun_verify_route(device->if_index, config, ipv6, error);
}

static bool utun_apply_family(void *self, const struct mesh_tun_l3 *config, bool ipv6,
                              struct mesh_tun_error *error)
{
    struct mesh_tun_utun *device = self;
    char address[INET6_ADDRSTRLEN];
    if (!inet_ntop(ipv6 ? AF_INET6 : AF_INET, ipv6 ? config->ipv6 : config->ipv4,
                   address, sizeof(address))) {
        mesh_tun_fail(error, "format utun interface address", errno);
        return false;
    }
    /* Point-to-point addresses use a host mask. The overlay subnet is
     * installed separately with an interface-bound route. */
    char *ipv4_args[] = {"/sbin/ifconfig", device->name, "inet", address,
                         address, "netmask", "255.255.255.255", "alias", NULL};
    char *ipv6_args[] = {"/sbin/ifconfig", device->name, "inet6", address,
                         "prefixlen", "128", "alias", NULL};
    return utun_run(ipv6 ? ipv6_args : ipv4_args, "configure utun interface address", error) &&
           utun_add_route(device, config, ipv6, error);
}

static int utun_wait_ipv6(int fd, const struct in6_ifreq *query)
{
    for (unsigned attempt = 0; attempt < 50; ++attempt) {
        struct in6_ifreq reply = *query;
        if (ioctl(fd, SIOCGIFAFLAG_IN6, &reply) < 0)
            return errno;
        int flags = reply.ifr_ifru.ifru_flags6;
        if (flags & IN6_IFF_DUPLICATED)
            return EADDRINUSE;
        if (!(flags & (IN6_IFF_TENTATIVE | IN6_IFF_DETACHED | IN6_IFF_OPTIMISTIC)))
            return 0;
        (void)poll(NULL, 0, 100);
    }
    return ETIMEDOUT;
}

static bool utun_ipv6_ready(const struct mesh_tun_utun *device,
                            const struct mesh_tun_l3 *config, struct mesh_tun_error *error)
{
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) {
        mesh_tun_fail(error, "open socket to verify utun IPv6 address", errno);
        return false;
    }
    struct in6_ifreq query = {0};
    memcpy(query.ifr_name, device->name, sizeof(query.ifr_name));
    struct sockaddr_in6 *address = &query.ifr_ifru.ifru_addr;
    address->sin6_len = sizeof(*address);
    address->sin6_family = AF_INET6;
    memcpy(&address->sin6_addr, config->ipv6, sizeof(config->ipv6));
    int failure = utun_wait_ipv6(fd, &query);
    close(fd);
    if (failure == 0)
        return true;
    mesh_tun_fail(error, "verify utun IPv6 address readiness", failure);
    return false;
}

static bool utun_finish(void *self, const struct mesh_tun_l3 *config, struct mesh_tun_error *error)
{
    struct mesh_tun_utun *device = self;
    char mtu[sizeof("65535")];
    int length = snprintf(mtu, sizeof(mtu), "%lu", (unsigned long)config->mtu);
    if (length < 0 || (size_t)length >= sizeof(mtu)) {
        mesh_tun_fail(error, "format utun MTU", EINVAL);
        return false;
    }
    char *args[] = {"/sbin/ifconfig", device->name, "mtu", mtu, "up", NULL};
    device->configured = utun_run(args, "configure utun MTU and bring link up", error) &&
                         (!config->enable_ipv6 || utun_ipv6_ready(device, config, error));
    return device->configured;
}

static struct mesh_tun_l3_result utun_configure(void *self, const struct mesh_tun_l3 *config,
                                                struct mesh_tun_error *error)
{
    const struct mesh_tun_utun *device = self;
    static const struct mesh_tun_l3_ops ops = {
        utun_inspect, utun_apply_family, utun_finish, utun_reset
    };
    return mesh_tun_apply_l3(self, device && device->configured, config, error, &ops);
}

static enum mesh_tun_status utun_read(void *self, uint8_t *packet, size_t capacity, size_t *length)
{
    struct mesh_tun_utun *device = self;
    *length = 0;
    if (!device || device->fd < 0)
        return MESH_TUN_CLOSED;
    ssize_t received = read(device->fd, device->receive, sizeof(device->receive));
    if (received < 0 && errno == EINTR)
        received = read(device->fd, device->receive, sizeof(device->receive));
    enum mesh_tun_status status = mesh_tun_posix_read_status(received);
    if (status != MESH_TUN_OK)
        return status;
    const uint8_t *payload;
    size_t size;
    if (!mesh_tun_utun_strip_pi(device->receive, (size_t)received, &payload, &size) ||
        !packet || size > capacity)
        return MESH_TUN_BAD_FRAME;
    memcpy(packet, payload, size);
    *length = size;
    return MESH_TUN_OK;
}

static enum mesh_tun_status utun_write(void *self, const uint8_t *packet, size_t length)
{
    struct mesh_tun_utun *device = self;
    if (!device || device->fd < 0)
        return MESH_TUN_CLOSED;
    unsigned version = mesh_tun_packet_version(packet, length);
    if (!version)
        return MESH_TUN_BAD_FRAME;
    uint32_t family = htonl(version == 4 ? AF_INET : AF_INET6);
    struct iovec frame[] = {{&family, sizeof(family)}, {(void *)packet, length}};
    ssize_t sent;
    do {
        sent = writev(device->fd, frame, 2);
    } while (sent < 0 && errno == EINTR);
    /* A short datagram cannot be continued in a second write. */
    return mesh_tun_posix_write_status(sent, sizeof(family) + length);
}

static enum mesh_tun_status utun_wait(void *self)
{
    const struct mesh_tun_utun *device = self;
    return device ? mesh_tun_posix_wait(device->fd, device->stop[0]) : MESH_TUN_CLOSED;
}

static enum mesh_tun_status utun_wake(void *self)
{
    const struct mesh_tun_utun *device = self;
    return device ? mesh_tun_posix_wake(device->stop[1]) : MESH_TUN_CLOSED;
}

struct mesh_tun_device_port mesh_tun_utun_device(void)
{
    return (struct mesh_tun_device_port){
        .open = utun_open, .close = utun_close,
        .configure_l3 = utun_configure, .inspect_conflicts = utun_inspect,
        .read_packet = utun_read, .write_packet = utun_write,
        .wait_ready = utun_wait, .wake = utun_wake
    };
}
#else
typedef int mesh_tun_utun_nonempty_translation_unit;
#endif

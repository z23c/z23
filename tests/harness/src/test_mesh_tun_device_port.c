/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Test Darwin TUN framing and the portable device contract with local fixtures.
 */
#include "test/test_core.h"
#include "../../../platform/adapters/outbound/network/src/mesh_tun_device_internal.h"
#include "../../../engine/composition/src/mesh_tun_internal.h"
#include "config/mesh_tun.h"
#include "platform/time_compat.h"

#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

#if defined(__APPLE__)
#include <errno.h>
#include <unistd.h>
#endif

static int utun_round_trip(unsigned version, uint8_t family, size_t packet_size)
{
    int failures = 0;
    uint8_t packet[40] = {0};
    packet[0] = (uint8_t)(version << 4);
    packet[packet_size - 1] = 0xa5;
    uint8_t frame[44];
    size_t frame_size;
    const uint8_t *view;
    size_t size;
    TEST_CASE("utun framing round-trip and output capacity") {
        ASSERT(mesh_tun_utun_prepend_pi(packet, packet_size, frame, sizeof(frame), &frame_size));
        ASSERT_EQ(frame_size, packet_size + 4);
        ASSERT_EQ(memcmp(frame, (uint8_t[]){0, 0, 0, family}, 4), 0);
        ASSERT(mesh_tun_utun_strip_pi(frame, frame_size, &view, &size));
        ASSERT(view == frame + 4);
        ASSERT_EQ(size, packet_size);
        ASSERT_EQ(memcmp(view, packet, size), 0);
        ASSERT(!mesh_tun_utun_prepend_pi(packet, packet_size, frame, frame_size - 1, &size));
        ASSERT_EQ(size, 0);
    } TEST_END
    return failures;
}

static int utun_short_frames(void)
{
    int failures = 0;
    uint8_t frame[44] = {0, 0, 0, 2, 0x45};
    const uint8_t *view = frame;
    size_t length = sizeof(frame);
    TEST_CASE("utun rejects short headers and undersized IP packets") {
        for (size_t size = 0; size < 24; ++size) {
            ASSERT(!mesh_tun_utun_strip_pi(frame, size, &view, &length));
            ASSERT(view == NULL);
            ASSERT_EQ(length, 0);
        }
        frame[3] = 30;
        frame[4] = 0x60;
        for (size_t size = 5; size < 44; ++size)
            ASSERT(!mesh_tun_utun_strip_pi(frame, size, &view, &length));
        ASSERT(!mesh_tun_utun_prepend_pi(frame + 4, 39, frame, sizeof(frame), &length));
        frame[4] = 0x45;
        ASSERT(!mesh_tun_utun_prepend_pi(frame + 4, 19, frame, sizeof(frame), &length));
    } TEST_END
    return failures;
}

static int utun_wrong_family(void)
{
    int failures = 0;
    uint8_t frame[44] = {0, 0, 0, 30, 0x45};
    const uint8_t *view;
    size_t length;
    TEST_CASE("utun rejects unknown families and both version mismatches") {
        ASSERT(!mesh_tun_utun_strip_pi(frame, sizeof(frame), &view, &length));
        frame[3] = 2;
        frame[4] = 0x60;
        ASSERT(!mesh_tun_utun_strip_pi(frame, sizeof(frame), &view, &length));
        frame[3] = 10; /* Linux's AF_INET6 is invalid on the utun wire. */
        ASSERT(!mesh_tun_utun_strip_pi(frame, sizeof(frame), &view, &length));
        frame[3] = 30;
        frame[0] = 1;
        ASSERT(!mesh_tun_utun_strip_pi(frame, sizeof(frame), &view, &length));
        frame[4] = 0x70;
        ASSERT(!mesh_tun_utun_prepend_pi(frame + 4, 40, frame, sizeof(frame), &length));
    } TEST_END
    return failures;
}

#if defined(__APPLE__)
static int utun_datagram_round_trip(const struct mesh_tun_device_port *port, int peer,
                                    uint8_t version, uint8_t family, size_t packet_size)
{
    int failures = 0;
    uint8_t packet[1500] = {version};
    for (size_t i = 1; i < packet_size; ++i)
        packet[i] = (uint8_t)i;
    uint8_t wire[sizeof(packet) + MESH_TUN_UTUN_HEADER_SIZE + 1];
    uint8_t received[sizeof(packet)];
    size_t length = 0;
    TEST_CASE("utun datagram I/O preserves the Darwin PI and the exact IP payload") {
        ASSERT_EQ(port->write_packet(port->self, packet, packet_size), MESH_TUN_OK);
        ssize_t wire_size = recv(peer, wire, sizeof(wire), MSG_DONTWAIT);
        ASSERT_EQ(wire_size, (ssize_t)(MESH_TUN_UTUN_HEADER_SIZE + packet_size));
        ASSERT_EQ(memcmp(wire, (uint8_t[]){0, 0, 0, family}, MESH_TUN_UTUN_HEADER_SIZE), 0);
        ASSERT_EQ(memcmp(wire + MESH_TUN_UTUN_HEADER_SIZE, packet, packet_size), 0);
        ASSERT_EQ(send(peer, wire, (size_t)wire_size, 0), wire_size);
        ASSERT_EQ(port->read_packet(port->self, received, packet_size, &length),
                  MESH_TUN_OK);
        ASSERT_EQ(length, packet_size);
        ASSERT_EQ(memcmp(received, packet, length), 0);
    } TEST_END
    return failures;
}

static int utun_datagram_bad_frames(const struct mesh_tun_device_port *port, int peer)
{
    int failures = 0;
    static const struct {
        size_t wire_size;
        size_t capacity;
        uint8_t family;
        uint8_t version;
    } cases[] = {
        {3, 40, 2, 0x45}, {4, 40, 2, 0x45},
        {23, 40, 2, 0x45}, {43, 40, 30, 0x60},
        {44, 40, 10, 0x60}, {44, 40, 2, 0x60}, {44, 40, 30, 0x45},
        {25, 20, 2, 0x45}, {44, 20, 2, 0x45},
    };
    TEST_CASE("utun datagram reads drop malformed and oversize datagrams within capacity") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
            uint8_t wire[44] = {0, 0, 0, cases[i].family, cases[i].version};
            uint8_t guarded[42];
            memset(guarded, 0xa5, sizeof(guarded));
            size_t length = sizeof(guarded);
            ASSERT_EQ(send(peer, wire, cases[i].wire_size, 0), (ssize_t)cases[i].wire_size);
            ASSERT_EQ(port->read_packet(port->self, guarded + 1, cases[i].capacity, &length),
                      MESH_TUN_BAD_FRAME);
            ASSERT_EQ(length, 0u);
            for (size_t j = 0; j < sizeof(guarded); ++j)
                ASSERT_EQ(guarded[j], 0xa5);
        }
    } TEST_END
    return failures;
}

static int utun_datagram_invalid_arguments(const struct mesh_tun_device_port *port, int peer)
{
    int failures = 0;
    uint8_t packet[40] = {0x45};
    const uint8_t wire[24] = {0, 0, 0, 2, 0x45};
    size_t length = sizeof(packet);
    TEST_CASE("utun datagram I/O preserves read statuses and rejects invalid packets") {
        ASSERT_EQ(send(peer, wire, 0, 0), 0);
        ASSERT_EQ(port->read_packet(port->self, packet, sizeof(packet), &length), MESH_TUN_CLOSED);
        ASSERT_EQ(length, 0u);
        ASSERT_EQ(send(peer, wire, sizeof(wire), 0), (ssize_t)sizeof(wire));
        ASSERT_EQ(port->read_packet(port->self, NULL, sizeof(packet), &length),
                  MESH_TUN_BAD_FRAME);
        ASSERT_EQ(length, 0u);
        ASSERT_EQ(send(peer, wire, sizeof(wire), 0), (ssize_t)sizeof(wire));
        ASSERT_EQ(port->read_packet(port->self, packet, 0, &length), MESH_TUN_BAD_FRAME);
        ASSERT_EQ(port->read_packet(port->self, packet, sizeof(packet), &length),
                  MESH_TUN_AGAIN);
        ASSERT_EQ(port->write_packet(port->self, NULL, sizeof(packet)), MESH_TUN_BAD_FRAME);
        ASSERT_EQ(port->write_packet(port->self, packet, 19), MESH_TUN_BAD_FRAME);
        ASSERT_EQ(port->write_packet(port->self, packet, MESH_TUN_PACKET_MAX + 1u),
                  MESH_TUN_BAD_FRAME);
        packet[0] = 0x60;
        ASSERT_EQ(port->write_packet(port->self, packet, 39), MESH_TUN_BAD_FRAME);
        packet[0] = 0x70;
        ASSERT_EQ(port->write_packet(port->self, packet, sizeof(packet)), MESH_TUN_BAD_FRAME);
        ASSERT_EQ(recv(peer, packet, sizeof(packet), MSG_DONTWAIT), -1);
        ASSERT(errno == EAGAIN || errno == EWOULDBLOCK);
    } TEST_END
    return failures;
}

static int utun_datagram_io(void)
{
    int failures = 0;
    int sockets[2] = {-1, -1};
    TEST_CASE("utun datagram I/O uses an unprivileged datagram socket pair") {
        ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets), 0);
        ASSERT(mesh_tun_posix_set_fd_flags(sockets[0]));
        struct mesh_tun_utun device = {.fd = sockets[0], .stop = {-1, -1}};
        struct mesh_tun_device_port port = mesh_tun_utun_device();
        port.self = &device;
        failures += utun_datagram_round_trip(&port, sockets[1], 0x45, 2, 20);
        failures += utun_datagram_round_trip(&port, sockets[1], 0x60, 30, 40);
        failures += utun_datagram_round_trip(&port, sockets[1], 0x45, 2, 1400);
        failures += utun_datagram_round_trip(&port, sockets[1], 0x60, 30, 1400);
        failures += utun_datagram_round_trip(&port, sockets[1], 0x45, 2, 1500);
        failures += utun_datagram_round_trip(&port, sockets[1], 0x60, 30, 1500);
        failures += utun_datagram_bad_frames(&port, sockets[1]);
        failures += utun_datagram_invalid_arguments(&port, sockets[1]);
    } TEST_END
    if (sockets[0] >= 0)
        close(sockets[0]);
    if (sockets[1] >= 0)
        close(sockets[1]);
    return failures;
}

static struct {
    int option;
    int current;
    int limit;
    int set_error;
    int get_result;
    socklen_t get_size;
    int attempts[4];
    size_t count;
} utun_buffer_fixture;

static int utun_get_buffer(int fd, int level, int option, void *value, socklen_t *size)
{
    if (fd != 1 || level != SOL_SOCKET || option != utun_buffer_fixture.option ||
        *size != sizeof(int))
        return -1;
    if (utun_buffer_fixture.get_result != 0)
        return utun_buffer_fixture.get_result;
    *size = utun_buffer_fixture.get_size;
    *(int *)value = utun_buffer_fixture.current;
    return 0;
}

static int utun_set_buffer(int fd, int level, int option, const void *value, socklen_t size)
{
    if (fd != 1 || level != SOL_SOCKET || option != utun_buffer_fixture.option ||
        size != sizeof(int) || utun_buffer_fixture.count >= 4)
        return -1;
    int target = *(const int *)value;
    utun_buffer_fixture.attempts[utun_buffer_fixture.count++] = target;
    if (target > utun_buffer_fixture.limit) {
        errno = utun_buffer_fixture.set_error;
        return -1;
    }
    utun_buffer_fixture.current = target;
    return 0;
}

static int utun_socket_buffer_steps(int option, int current, int limit, int set_error,
                                    size_t expected_count, int expected_size)
{
    int failures = 0;
    utun_buffer_fixture.option = option;
    utun_buffer_fixture.current = current;
    utun_buffer_fixture.limit = limit;
    utun_buffer_fixture.set_error = set_error;
    utun_buffer_fixture.get_result = 0;
    utun_buffer_fixture.get_size = sizeof(int);
    utun_buffer_fixture.count = 0;
    TEST_CASE("utun socket buffer sizing steps down without lowering the current size") {
        mesh_tun_utun_raise_socket_buffer(1, option, utun_get_buffer, utun_set_buffer);
        ASSERT_EQ(utun_buffer_fixture.count, expected_count);
        for (size_t i = 0; i < expected_count; ++i)
            ASSERT_EQ(utun_buffer_fixture.attempts[i], (4 * 1024 * 1024) >> i);
        ASSERT_EQ(utun_buffer_fixture.current, expected_size);
    } TEST_END
    return failures;
}

static int utun_socket_buffer_invalid_get(int option, int get_result, socklen_t get_size,
                                          int current)
{
    int failures = 0;
    utun_buffer_fixture.option = option;
    utun_buffer_fixture.current = current;
    utun_buffer_fixture.limit = 4 * 1024 * 1024;
    utun_buffer_fixture.set_error = 0;
    utun_buffer_fixture.get_result = get_result;
    utun_buffer_fixture.get_size = get_size;
    utun_buffer_fixture.count = 0;
    TEST_CASE("utun socket buffer sizing refuses failed, malformed, or negative getsockopt") {
        mesh_tun_utun_raise_socket_buffer(1, option, utun_get_buffer, utun_set_buffer);
        ASSERT_EQ(utun_buffer_fixture.count, 0u);
        ASSERT_EQ(utun_buffer_fixture.current, current);
    } TEST_END
    return failures;
}

static int utun_socket_buffers(void)
{
    const int mib = 1024 * 1024;
    int failures = utun_socket_buffer_steps(SO_RCVBUF, 128 * 1024, mib, ENOBUFS, 3, mib);
    failures += utun_socket_buffer_steps(SO_SNDBUF, 128 * 1024, mib / 2, EINVAL, 4, mib / 2);
    failures += utun_socket_buffer_steps(SO_SNDBUF, 128 * 1024, 0, EPERM, 4, 128 * 1024);
    failures += utun_socket_buffer_steps(SO_RCVBUF, 3 * mib, 2 * mib, ENOBUFS, 1, 3 * mib);
    failures += utun_socket_buffer_steps(SO_SNDBUF, 8 * mib, 4 * mib, ENOBUFS, 0, 8 * mib);
    failures += utun_socket_buffer_invalid_get(SO_RCVBUF, 0, sizeof(int), -1);
    failures += utun_socket_buffer_invalid_get(SO_SNDBUF, -1, sizeof(int), 128 * 1024);
    failures += utun_socket_buffer_invalid_get(SO_RCVBUF, 0, sizeof(int) - 1, 128 * 1024);
    return failures;
}
#endif

struct tun_configuration_mock {
    enum mesh_tun_conflict conflict;
    bool fail_ipv6;
    bool fail_finish;
    bool device_open;
    unsigned owned_addresses;
    unsigned other_addresses;
    unsigned changes;
    unsigned rollbacks;
};

static enum mesh_tun_conflict tun_mock_inspect(void *self, const struct mesh_tun_l3 *config,
                                              struct mesh_tun_error *error)
{
    (void)config;
    (void)error;
    const struct tun_configuration_mock *device = self;
    return device->conflict;
}

static bool tun_mock_apply(void *self, const struct mesh_tun_l3 *config, bool ipv6,
                           struct mesh_tun_error *error)
{
    (void)config;
    struct tun_configuration_mock *device = self;
    ++device->changes;
    if (ipv6 && device->fail_ipv6) {
        mesh_tun_fail(error, "configure mock IPv6", 1);
        return false;
    }
    ++device->owned_addresses;
    return true;
}

static bool tun_mock_finish(void *self, const struct mesh_tun_l3 *config,
                            struct mesh_tun_error *error)
{
    (void)config;
    struct tun_configuration_mock *device = self;
    if (device->fail_finish) {
        mesh_tun_fail(error, "bring mock interface up", 2);
        return false;
    }
    return true;
}

static void tun_mock_reset(void *self)
{
    struct tun_configuration_mock *device = self;
    ++device->rollbacks;
    device->owned_addresses = 0;
    device->device_open = false;
}

static struct mesh_tun_l3_result tun_mock_configure(void *self,
    const struct mesh_tun_l3 *config, struct mesh_tun_error *error)
{
    static const struct mesh_tun_l3_ops ops = {
        tun_mock_inspect, tun_mock_apply, tun_mock_finish, tun_mock_reset
    };
    return mesh_tun_apply_l3(self, false, config, error, &ops);
}

static int tun_configuration_refusal(enum mesh_tun_conflict conflict)
{
    int failures = 0;
    struct tun_configuration_mock device = {
        .conflict = conflict, .device_open = true, .other_addresses = 1
    };
    struct mesh_tun_device_port port = {
        .self = &device, .inspect_conflicts = tun_mock_inspect, .configure_l3 = tun_mock_configure
    };
    const struct mesh_tun_l3 config = {.ipv4 = {10, 7}, .ipv4_prefix = 16, .mtu = 1400};
    TEST_CASE("TUN configuration releases the owned device on overlap or uncertainty") {
        struct mesh_tun_l3_result result = port.configure_l3(port.self, &config, NULL);
        ASSERT_EQ(result.status, MESH_TUN_ERROR);
        ASSERT_EQ(result.conflict, conflict);
        ASSERT(!result.ipv4_ready && !result.ipv6_ready);
        ASSERT_EQ(device.changes, 0);
        ASSERT_EQ(device.rollbacks, 1);
        ASSERT(!device.device_open);
        ASSERT_EQ(device.owned_addresses, 0);
        ASSERT_EQ(device.other_addresses, 1);
    } TEST_END
    return failures;
}

static int tun_configuration_rollback(bool fail_ipv6)
{
    int failures = 0;
    struct tun_configuration_mock device = {
        .fail_ipv6 = fail_ipv6, .fail_finish = !fail_ipv6, .device_open = true, .other_addresses = 1
    };
    struct mesh_tun_device_port port = {.self = &device, .configure_l3 = tun_mock_configure};
    const struct mesh_tun_l3 config = {.ipv4 = {10, 7}, .ipv4_prefix = 16,
        .ipv6 = {0xfd, 7}, .ipv6_prefix = 64, .enable_ipv6 = true, .mtu = 1400};
    struct mesh_tun_error error = {0};
    TEST_CASE("TUN configuration rolls back owned state on IPv6 or link failure") {
        struct mesh_tun_l3_result result = port.configure_l3(port.self, &config, &error);
        ASSERT_EQ(result.status, MESH_TUN_ERROR);
        ASSERT_EQ(result.conflict, MESH_TUN_CONFLICT_CLEAR);
        ASSERT(!result.ipv4_ready && !result.ipv6_ready);
        ASSERT_EQ(device.changes, 2);
        ASSERT_EQ(device.owned_addresses, 0);
        ASSERT_EQ(device.rollbacks, 1);
        ASSERT(!device.device_open);
        ASSERT_EQ(device.other_addresses, 1);
        ASSERT_EQ(error.native_code, fail_ipv6 ? 1u : 2u);
    } TEST_END
    return failures;
}

static int tun_configuration_ready(bool ipv6)
{
    int failures = 0;
    struct tun_configuration_mock device = {.device_open = true};
    struct mesh_tun_l3 config = {.ipv4 = {10, 7}, .ipv4_prefix = 16,
        .ipv6 = {0xfd, 7}, .ipv6_prefix = 64, .enable_ipv6 = ipv6, .mtu = 1400};
    TEST_CASE("TUN configuration reports the requested families ready") {
        struct mesh_tun_l3_result result = tun_mock_configure(&device, &config, NULL);
        ASSERT_EQ(result.status, MESH_TUN_OK);
        ASSERT(result.ipv4_ready);
        ASSERT_EQ(result.ipv6_ready, ipv6);
        ASSERT_EQ(device.owned_addresses, ipv6 ? 2u : 1u);
        ASSERT_EQ(device.rollbacks, 0);
        ASSERT(device.device_open);
    } TEST_END
    return failures;
}

static int tun_prefixes(void)
{
    int failures = 0;
    const uint8_t first[] = {10, 7, 95, 3};
    const uint8_t second[] = {10, 7, 64, 4};
    const uint8_t third[] = {10, 7, 96, 4};
    uint8_t network[4];
    TEST_CASE("TUN prefix comparison handles containment and partial bytes") {
        ASSERT(mesh_tun_prefix_overlap(first, 19, second, 32));
        ASSERT(mesh_tun_prefix_overlap(second, 32, first, 19));
        ASSERT(!mesh_tun_prefix_overlap(first, 19, third, 32));
        mesh_tun_prefix_address(network, first, sizeof(first), 19);
        ASSERT_EQ(memcmp(network, (uint8_t[]){10, 7, 64, 0}, sizeof(network)), 0);
    } TEST_END
    return failures;
}

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

struct tun_pipe_device {
    int packets[2];
    int stop[2];
    enum mesh_tun_status wait_result;
};

static void tun_pipe_close(void **self)
{
    struct tun_pipe_device *device = *self;
    int fds[] = {device->packets[0], device->packets[1], device->stop[0], device->stop[1]};
    for (size_t i = 0; i < sizeof(fds) / sizeof(*fds); ++i)
        if (fds[i] >= 0)
            close(fds[i]);
    *self = NULL;
}

static enum mesh_tun_status tun_pipe_wait(void *self)
{
    const struct tun_pipe_device *device = self;
    return mesh_tun_posix_wait(device->packets[0], device->stop[0]);
}

static enum mesh_tun_status tun_pipe_wake(void *self)
{
    const struct tun_pipe_device *device = self;
    return mesh_tun_posix_wake(device->stop[1]);
}

static enum mesh_tun_status tun_pipe_read(void *self, uint8_t *packet, size_t capacity,
                                         size_t *length)
{
    const struct tun_pipe_device *device = self;
    ssize_t count = read(device->packets[0], packet, capacity);
    *length = count > 0 ? (size_t)count : 0;
    return mesh_tun_posix_read_status(count);
}

static enum mesh_tun_status tun_pipe_write(void *self, const uint8_t *packet, size_t length)
{
    const struct tun_pipe_device *device = self;
    /* Inject a partial write by limiting the fixture's underlying write. */
    size_t limit = length > 1 ? length - 1 : length;
    return mesh_tun_posix_write_status(write(device->packets[1], packet, limit), length);
}

static void *tun_pipe_wait_worker(void *self)
{
    struct mesh_tun_device_port *port = self;
    struct tun_pipe_device *device = port->self;
    device->wait_result = port->wait_ready(port->self);
    return NULL;
}

static int tun_pipe_io(struct mesh_tun_device_port *port)
{
    int failures = 0;
    const struct tun_pipe_device *device = port->self;
    uint8_t packet[2] = {0x45, 0};
    size_t size;
    TEST_CASE("TUN POSIX readiness and packet I/O status mapping") {
        ASSERT_EQ(port->read_packet(port->self, packet, sizeof(packet), &size), MESH_TUN_AGAIN);
        ASSERT_EQ(size, 0);
        ASSERT_EQ(port->write_packet(port->self, packet, sizeof(packet)), MESH_TUN_SHORT_WRITE);
        ASSERT_EQ(port->wait_ready(port->self), MESH_TUN_OK);
        ASSERT_EQ(port->read_packet(port->self, packet, sizeof(packet), &size), MESH_TUN_OK);
        ASSERT_EQ(size, 1);
        ASSERT_EQ(packet[0], 0x45);
        ASSERT_EQ(mesh_tun_posix_write_status(write(device->packets[0], packet, 1), 1), MESH_TUN_ERROR);
    } TEST_END
    return failures;
}

static int tun_pipe_stop(struct mesh_tun_device_port *port)
{
    int failures = 0;
    struct tun_pipe_device *device = port->self;
    pthread_t worker;
    bool needs_join = false;
    TEST_CASE("TUN POSIX stop wakes a reader and stays signaled until close") {
        ASSERT_EQ(pthread_create(&worker, NULL, tun_pipe_wait_worker, port), 0);
        needs_join = true;
        ASSERT_EQ(port->wake(port->self), MESH_TUN_OK);
        int joined = pthread_join(worker, NULL);
        needs_join = false;
        ASSERT_EQ(joined, 0);
        ASSERT_EQ(device->wait_result, MESH_TUN_STOPPED);
        ASSERT_EQ(port->wait_ready(port->self), MESH_TUN_STOPPED);
    } TEST_END
    if (needs_join) {
        /* Signal EOF on the packet pipe if the stop pipe failed to wake the worker. */
        close(device->packets[1]);
        device->packets[1] = -1;
        TEST_DISCARD(pthread_join(worker, NULL));
    }
    return failures;
}

static int tun_pipe_contract(void)
{
    int failures = 0;
    struct tun_pipe_device device = {.packets = {-1, -1}, .stop = {-1, -1}};
    struct mesh_tun_device_port port = {
        .self = &device, .close = tun_pipe_close, .wait_ready = tun_pipe_wait,
        .wake = tun_pipe_wake, .read_packet = tun_pipe_read, .write_packet = tun_pipe_write
    };
    TEST_CASE("TUN POSIX device fixture opens nonblocking pipes") {
        ASSERT(mesh_tun_posix_open_stop_pipe(device.packets));
        ASSERT(mesh_tun_posix_open_stop_pipe(device.stop));
        failures += tun_pipe_io(&port);
        failures += tun_pipe_stop(&port);
    } TEST_END
    port.close(&port.self);
    return failures + (port.self != NULL);
}
#endif

struct tun_lifecycle_fixture {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    enum mesh_tun_conflict conflict;
    bool fail_configure;
    bool bad_frame;
    bool ready;
    bool stopping;
    bool reader_saw_stop;
    bool closed_after_stop;
    bool track_reader_exit;
    bool reader_exited;
    bool closed_after_exit;
    pthread_key_t reader_exit_key;
    enum mesh_tun_status wait_status, read_status;
    unsigned opens, inspections, configurations;
    atomic_uint closes;
    unsigned waits, reads, wakes, writes;
    unsigned packet_count;
    enum mesh_tun_status write_result;
    struct mesh_tun_l3 inspected, configured;
    uint8_t packet[28], written[28];
    size_t written_length;
};

/* The port's open takes only an initially empty handle. Tests run serially. */
static struct tun_lifecycle_fixture *g_lifecycle_fixture;

static void lifecycle_reader_exit(void *self)
{
    struct tun_lifecycle_fixture *fixture = self;
    (void)pthread_mutex_lock(&fixture->lock);
    fixture->reader_exited = true;
    (void)pthread_mutex_unlock(&fixture->lock);
}

static enum mesh_tun_status lifecycle_open(void **self, struct mesh_tun_error *error)
{
    (void)error;
    struct tun_lifecycle_fixture *fixture = g_lifecycle_fixture;
    fixture->opens++;
    *self = fixture;
    return MESH_TUN_OK;
}

static void lifecycle_close(void **self)
{
    struct tun_lifecycle_fixture *fixture = *self;
    (void)pthread_mutex_lock(&fixture->lock);
    fixture->closed_after_stop = fixture->reader_saw_stop;
    fixture->closed_after_exit = fixture->reader_exited;
    fixture->closes++;
    (void)pthread_mutex_unlock(&fixture->lock);
    *self = NULL;
}

static enum mesh_tun_conflict lifecycle_inspect(void *self,
    const struct mesh_tun_l3 *config, struct mesh_tun_error *error)
{
    (void)error;
    struct tun_lifecycle_fixture *fixture = self;
    fixture->inspections++;
    fixture->inspected = *config;
    return fixture->conflict;
}

static struct mesh_tun_l3_result lifecycle_configure(void *self,
    const struct mesh_tun_l3 *config, struct mesh_tun_error *error)
{
    struct tun_lifecycle_fixture *fixture = self;
    fixture->configurations++;
    fixture->configured = *config;
    if (fixture->fail_configure)
        return (struct mesh_tun_l3_result){
            .status = mesh_tun_fail(error, "fake configure L3", 17)
        };
    return (struct mesh_tun_l3_result){
        .status = MESH_TUN_OK, .ipv4_ready = true, .ipv6_ready = config->enable_ipv6
    };
}

static enum mesh_tun_status lifecycle_wait(void *self)
{
    struct tun_lifecycle_fixture *fixture = self;
    if (fixture->track_reader_exit && pthread_setspecific(fixture->reader_exit_key, self) != 0)
        return MESH_TUN_ERROR;
    (void)pthread_mutex_lock(&fixture->lock);
    fixture->waits++;
    (void)pthread_cond_broadcast(&fixture->changed);
    while (!fixture->ready && !fixture->stopping)
        (void)pthread_cond_wait(&fixture->changed, &fixture->lock);
    bool stopping = fixture->stopping;
    fixture->reader_saw_stop = stopping;
    fixture->ready = false;
    (void)pthread_mutex_unlock(&fixture->lock);
    return stopping ? MESH_TUN_STOPPED : fixture->wait_status;
}

static enum mesh_tun_status lifecycle_wake(void *self)
{
    struct tun_lifecycle_fixture *fixture = self;
    (void)pthread_mutex_lock(&fixture->lock);
    fixture->wakes++;
    fixture->stopping = true;
    (void)pthread_cond_broadcast(&fixture->changed);
    (void)pthread_mutex_unlock(&fixture->lock);
    return MESH_TUN_OK;
}

static enum mesh_tun_status lifecycle_read(void *self, uint8_t *packet,
                                           size_t capacity, size_t *length)
{
    struct tun_lifecycle_fixture *fixture = self;
    *length = 0;
    unsigned index = fixture->reads++;
    if (fixture->read_status != MESH_TUN_OK)
        return fixture->read_status;
    if (fixture->bad_frame && index == 0)
        return MESH_TUN_BAD_FRAME;
    if (index >= fixture->packet_count + fixture->bad_frame)
        return MESH_TUN_AGAIN;
    if (capacity < sizeof(fixture->packet))
        return MESH_TUN_BAD_FRAME;
    memcpy(packet, fixture->packet, sizeof(fixture->packet));
    *length = sizeof(fixture->packet);
    return MESH_TUN_OK;
}

static enum mesh_tun_status lifecycle_write(void *self, const uint8_t *packet,
                                            size_t length)
{
    struct tun_lifecycle_fixture *fixture = self;
    fixture->writes++;
    fixture->written_length = length;
    if (length <= sizeof(fixture->written))
        memcpy(fixture->written, packet, length);
    return fixture->write_result;
}

static const struct mesh_tun_device_port k_lifecycle_port = {
    .open = lifecycle_open, .close = lifecycle_close, .configure_l3 = lifecycle_configure,
    .inspect_conflicts = lifecycle_inspect, .read_packet = lifecycle_read,
    .write_packet = lifecycle_write, .wait_ready = lifecycle_wait, .wake = lifecycle_wake
};

static bool lifecycle_wait_for_reader(struct tun_lifecycle_fixture *fixture, unsigned waits)
{
    struct timespec deadline;
    if (platform_time_realtime_timespec(&deadline) != 0)
        return false;
    deadline.tv_sec += 5;
    (void)pthread_mutex_lock(&fixture->lock);
    int error = 0;
    while (fixture->waits < waits && error == 0)
        error = pthread_cond_timedwait(&fixture->changed, &fixture->lock, &deadline);
    bool reached = fixture->waits >= waits;
    (void)pthread_mutex_unlock(&fixture->lock);
    return reached;
}

static void lifecycle_signal_packet(struct tun_lifecycle_fixture *fixture)
{
    (void)pthread_mutex_lock(&fixture->lock);
    fixture->ready = true;
    (void)pthread_cond_signal(&fixture->changed);
    (void)pthread_mutex_unlock(&fixture->lock);
}

static int lifecycle_route_fallback(enum mesh_tun_conflict conflict, const char *reason)
{
    int failures = 0;
    struct tun_lifecycle_fixture fixture = {
        .lock = PTHREAD_MUTEX_INITIALIZER,
        .conflict = conflict, .fail_configure = true,
    };
    const struct mesh_overlay_ip ip = {.ipv4 = {100, 64, 0, 1}};
    char detail[MESH_TUN_REASON_MAX];
    g_lifecycle_fixture = &fixture;
    enum mesh_tun_mode mode =
        mesh_tun_test_open_port(&k_lifecycle_port, &ip, detail, sizeof(detail));
    struct mesh_tun_stats stats;
    mesh_tun_get_stats(&stats);
    mesh_tun_close_device();
    (void)pthread_mutex_destroy(&fixture.lock);
    g_lifecycle_fixture = NULL;
    TEST_CASE("composition TUN port falls back before starting a reader") {
        ASSERT_EQ(mode, MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_EQ(stats.mode, mode);
        ASSERT_STR_EQ(stats.reason, detail);
        ASSERT(strstr(detail, reason) == detail);
        ASSERT(!stats.configured && !stats.ipv4_ready && !stats.ipv6_ready);
        ASSERT_EQ(fixture.opens, 1u);
        ASSERT_EQ(fixture.inspections, 1u);
        ASSERT_EQ(fixture.configurations, conflict == MESH_TUN_CONFLICT_CLEAR ? 1u : 0u);
        ASSERT_EQ(fixture.closes, 1u);
        ASSERT_EQ(fixture.wakes, 0u);
    } TEST_END
    return failures;
}

static void lifecycle_write_packets(struct tun_lifecycle_fixture *fixture)
{
    mesh_tun_test_write_packet(fixture->packet, sizeof(fixture->packet));
    if (!fixture->bad_frame)
        return;
    const enum mesh_tun_status failures[] = {MESH_TUN_AGAIN, MESH_TUN_SHORT_WRITE,
                                             MESH_TUN_ERROR};
    for (size_t i = 0; i < sizeof(failures) / sizeof(*failures); ++i) {
        fixture->write_result = failures[i];
        mesh_tun_test_write_packet(fixture->packet, sizeof(fixture->packet));
    }
}

static int lifecycle_packet_io(struct tun_lifecycle_fixture *fixture,
                               const struct mesh_overlay_ip *local)
{
    int failures = 0;
    TEST_CASE("composition TUN reader waits for readiness and sends through mesh validation") {
        ASSERT(lifecycle_wait_for_reader(fixture, 1));
        ASSERT_EQ(fixture->reads, 0u);
        lifecycle_signal_packet(fixture);
        ASSERT(lifecycle_wait_for_reader(fixture, 2));
        ASSERT_EQ(fixture->reads, fixture->packet_count + fixture->bad_frame + 1u);
        lifecycle_write_packets(fixture);

        struct mesh_tun_stats stats;
        mesh_tun_get_stats(&stats);
        ASSERT_EQ(stats.mode, MESH_TUN_MODE_ACTIVE);
        ASSERT(stats.configured && stats.ipv4_ready);
        ASSERT_EQ(stats.ipv6_ready, !fixture->bad_frame);
        ASSERT_EQ(stats.mtu, MESH_OVERLAY_MTU);
        ASSERT_EQ(fixture->inspected.ipv4_prefix, 10u);
        ASSERT_EQ(fixture->configured.ipv6_prefix, 32u);
        ASSERT_EQ(memcmp(fixture->configured.ipv4, local->ipv4, sizeof(local->ipv4)), 0);
        ASSERT_EQ(memcmp(fixture->configured.ipv6, local->ipv6, sizeof(local->ipv6)), 0);
        /* The IP packet reaches mesh routing and is refused without an authorized peer. */
        ASSERT_EQ(stats.outbound_refused, (uint64_t)fixture->packet_count);
        ASSERT_EQ(stats.tun_tx_packets, UINT64_C(0));
        ASSERT_EQ(stats.tun_tx_drops, (uint64_t)fixture->packet_count + fixture->bad_frame);
        ASSERT_EQ(stats.tun_pump_batches, fixture->bad_frame ? UINT64_C(2) : UINT64_C(1));
        ASSERT_EQ(stats.tun_rx_packets, UINT64_C(1));
        ASSERT_EQ(stats.tun_rx_drops_eagain, fixture->bad_frame ? UINT64_C(1) : UINT64_C(0));
        ASSERT_EQ(stats.tun_rx_drops_error, fixture->bad_frame ? UINT64_C(2) : UINT64_C(0));
        ASSERT_EQ(fixture->writes, fixture->bad_frame ? 4u : 1u);
        ASSERT_EQ(fixture->written_length, sizeof(fixture->packet));
        ASSERT_EQ(memcmp(fixture->written, fixture->packet, sizeof(fixture->packet)), 0);
    } TEST_END
    return failures;
}

static int lifecycle_active(bool bad_frame)
{
    int failures = 0;
    struct tun_lifecycle_fixture fixture = {
        .lock = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER,
        .bad_frame = bad_frame, .packet_count = bad_frame ? 65u : 1u,
        .packet = {0x45, 0, 0, 28, [8] = 64, 17},
    };
    const uint8_t key[32] = {1};
    struct mesh_overlay_ip local;
    mesh_tun_test_reset();
    TEST_CASE("composition TUN opens, configures, wakes and closes an owned port") {
        ASSERT(mesh_overlay_derive_ip(key, &local));
        mesh_tun_test_set_local_pubkey(key);
        if (bad_frame)
            memset(local.ipv6, 0, sizeof(local.ipv6));
        memcpy(fixture.packet + 12, local.ipv4, sizeof(local.ipv4));
        memcpy(fixture.packet + 16, (uint8_t[]){100, 64, 0, 1}, 4);
        g_lifecycle_fixture = &fixture;
        ASSERT_EQ(mesh_tun_test_open_port(&k_lifecycle_port, &local, NULL, 0),
                  MESH_TUN_MODE_ACTIVE);
        failures += lifecycle_packet_io(&fixture, &local);
        mesh_tun_close_device();
        struct mesh_tun_stats stats;
        mesh_tun_get_stats(&stats);
        ASSERT_EQ(stats.mode, MESH_TUN_MODE_OFF);
        ASSERT_EQ(fixture.opens, 1u);
        ASSERT_EQ(fixture.inspections, 1u);
        ASSERT_EQ(fixture.configurations, 1u);
        ASSERT_EQ(fixture.wakes, 1u);
        ASSERT(fixture.closed_after_stop);
        ASSERT_EQ(fixture.closes, 1u);
    } TEST_END
    mesh_tun_test_reset();
    g_lifecycle_fixture = NULL;
    (void)pthread_cond_destroy(&fixture.changed);
    (void)pthread_mutex_destroy(&fixture.lock);
    return failures;
}

static bool lifecycle_wait_for_fallback(struct mesh_tun_stats *stats)
{
    const int64_t deadline = platform_time_monotonic_us() + 5000000;
    do {
        mesh_tun_get_stats(stats);
        if (stats->mode == MESH_TUN_MODE_SOCKS5_ONLY)
            return true;
        platform_sleep_ms(1);
    } while (platform_time_monotonic_us() < deadline);
    return false;
}

#ifdef __linux__
static int linux_reader_fault(void)
{
    int failures = 0;
    int packets[2] = {-1, -1};
    bool attached = false;
    TEST_CASE("Linux TUN step joins a faulted reader and closes its fd") {
        ASSERT(mesh_tun_posix_open_stop_pipe(packets));
        attached = mesh_tun_test_attach_fd(packets[0], NULL);
        ASSERT(attached);
        close(packets[1]);
        packets[1] = -1;

        struct mesh_tun_stats before, after;
        ASSERT(lifecycle_wait_for_fallback(&before));
        ASSERT(fcntl(packets[0], F_GETFD) >= 0);
        mesh_tun_step();
        ASSERT_EQ(fcntl(packets[0], F_GETFD), -1);
        ASSERT_EQ(errno, EBADF);
        mesh_tun_get_stats(&after);
        ASSERT_EQ(after.mode, MESH_TUN_MODE_SOCKS5_ONLY);
        ASSERT_STR_EQ(after.reason, before.reason);
    } TEST_END
    if (attached)
        mesh_tun_close_device();
    else if (packets[0] >= 0)
        close(packets[0]);
    if (packets[1] >= 0)
        close(packets[1]);
    return failures;
}
#endif

enum tun_fault_cleanup {
    TUN_FAULT_STEP,
    TUN_FAULT_CLOSE,
    TUN_FAULT_REOPEN,
};

static int lifecycle_reader_fault(enum mesh_tun_status wait_status,
                                  enum mesh_tun_status read_status, const char *reason,
                                  enum tun_fault_cleanup cleanup)
{
    int failures = 0;
    struct tun_lifecycle_fixture fixture = {
        .lock = PTHREAD_MUTEX_INITIALIZER, .changed = PTHREAD_COND_INITIALIZER,
        .track_reader_exit = true, .wait_status = wait_status, .read_status = read_status,
    };
    const struct mesh_overlay_ip ip = {.ipv4 = {100, 64, 0, 1}};
    bool key_created = false;
    TEST_CASE("composition TUN drops writes and reclaims a faulted reader") {
        ASSERT_EQ(pthread_key_create(&fixture.reader_exit_key, lifecycle_reader_exit), 0);
        key_created = true;
        g_lifecycle_fixture = &fixture;
        ASSERT_EQ(mesh_tun_test_open_port(&k_lifecycle_port, &ip, NULL, 0), MESH_TUN_MODE_ACTIVE);
        ASSERT(lifecycle_wait_for_reader(&fixture, 1));
        lifecycle_signal_packet(&fixture);

        struct mesh_tun_stats before, after;
        ASSERT(lifecycle_wait_for_fallback(&before));
        ASSERT(strstr(before.reason, reason));
        mesh_tun_test_write_packet(fixture.packet, sizeof(fixture.packet));
        mesh_tun_get_stats(&after);
        ASSERT_EQ(after.tun_rx_drops_error, before.tun_rx_drops_error + 1u);
        ASSERT_EQ(after.tun_rx_packets, before.tun_rx_packets);
        ASSERT_EQ(fixture.writes, 0u);
        ASSERT_EQ(fixture.closes, 0u);
        ASSERT_EQ(fixture.reads, wait_status == MESH_TUN_OK ? 1u : 0u);

        if (cleanup == TUN_FAULT_CLOSE)
            mesh_tun_close_device();
        else if (cleanup == TUN_FAULT_REOPEN)
            ASSERT_EQ(mesh_tun_test_open_port(&k_lifecycle_port, &ip, NULL, 0),
                      MESH_TUN_MODE_ACTIVE);
        else
            mesh_tun_step();
        /* Check the requested lifecycle owner reclaimed the old reader. */
        ASSERT_EQ(fixture.wakes, 0u);
        ASSERT_EQ(fixture.closes, 1u);
        ASSERT(fixture.closed_after_exit);

        mesh_tun_step();
        ASSERT_EQ(fixture.closes, 1u);
        mesh_tun_get_stats(&after);
        if (cleanup == TUN_FAULT_REOPEN) {
            ASSERT_EQ(after.mode, MESH_TUN_MODE_ACTIVE);
            ASSERT(after.configured && after.ipv4_ready);
            ASSERT_EQ(fixture.opens, 2u);
            ASSERT(lifecycle_wait_for_reader(&fixture, 2));
        } else {
            ASSERT_EQ(after.mode, cleanup == TUN_FAULT_STEP ? MESH_TUN_MODE_SOCKS5_ONLY :
                                                              MESH_TUN_MODE_OFF);
            ASSERT_STR_EQ(after.reason, cleanup == TUN_FAULT_STEP ? before.reason : "");
            ASSERT(!after.configured && !after.ipv4_ready && !after.ipv6_ready);
        }
    } TEST_END
    mesh_tun_close_device();
    g_lifecycle_fixture = NULL;
    if (key_created)
        (void)pthread_key_delete(fixture.reader_exit_key);
    (void)pthread_cond_destroy(&fixture.changed);
    (void)pthread_mutex_destroy(&fixture.lock);
    return failures;
}

int test_mesh_tun_device_port(void)
{
    int failures = utun_round_trip(4, 2, 20);
    failures += utun_round_trip(6, 30, 40);
    failures += utun_short_frames();
    failures += utun_wrong_family();
#if defined(__APPLE__)
    failures += utun_datagram_io();
    failures += utun_socket_buffers();
#endif
    failures += tun_configuration_refusal(MESH_TUN_CONFLICT_OVERLAP);
    failures += tun_configuration_refusal(MESH_TUN_CONFLICT_UNCERTAIN);
    failures += tun_configuration_rollback(true);
    failures += tun_configuration_rollback(false);
    failures += tun_configuration_ready(false);
    failures += tun_configuration_ready(true);
    failures += tun_prefixes();
    failures += lifecycle_route_fallback(MESH_TUN_CONFLICT_OVERLAP, "route_conflict");
    failures += lifecycle_route_fallback(MESH_TUN_CONFLICT_UNCERTAIN, "route_check_uncertain");
    failures += lifecycle_route_fallback(MESH_TUN_CONFLICT_CLEAR, "l3_config_failed");
    failures += lifecycle_active(false);
    failures += lifecycle_active(true);
    failures += lifecycle_reader_fault(MESH_TUN_ERROR, MESH_TUN_OK,
                                       "failed in wait_ready", TUN_FAULT_STEP);
    failures += lifecycle_reader_fault(MESH_TUN_OK, MESH_TUN_ERROR,
                                       "failed in read_packet", TUN_FAULT_STEP);
    failures += lifecycle_reader_fault(MESH_TUN_STOPPED, MESH_TUN_OK,
                                       "stopped unexpectedly in wait_ready", TUN_FAULT_CLOSE);
    failures += lifecycle_reader_fault(MESH_TUN_OK, MESH_TUN_STOPPED,
                                       "stopped unexpectedly in read_packet", TUN_FAULT_REOPEN);
#ifdef __linux__
    failures += linux_reader_fault();
#endif
#if !defined(_WIN32)
    failures += tun_pipe_contract();
#endif
    return failures;
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Test Darwin TUN framing and the portable device contract with local fixtures.
 */
#include "test/test_core.h"
#include "../../../platform/adapters/outbound/network/src/mesh_tun_device_internal.h"

#include <string.h>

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
#include <pthread.h>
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

int test_mesh_tun_device_port(void)
{
    int failures = utun_round_trip(4, 2, 20);
    failures += utun_round_trip(6, 30, 40);
    failures += utun_short_frames();
    failures += utun_wrong_family();
    failures += tun_configuration_refusal(MESH_TUN_CONFLICT_OVERLAP);
    failures += tun_configuration_refusal(MESH_TUN_CONFLICT_UNCERTAIN);
    failures += tun_configuration_rollback(true);
    failures += tun_configuration_rollback(false);
    failures += tun_configuration_ready(false);
    failures += tun_configuration_ready(true);
    failures += tun_prefixes();
#if !defined(_WIN32)
    failures += tun_pipe_contract();
#endif
    return failures;
}

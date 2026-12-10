/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Define the portable contract for native layer-3 TUN devices.
 */
#ifndef ZCL_PORTS_MESH_TUN_DEVICE_PORT_H
#define ZCL_PORTS_MESH_TUN_DEVICE_PORT_H

#include <stddef.h>
#include <stdint.h>

enum mesh_tun_status {
    MESH_TUN_OK,
    MESH_TUN_AGAIN,
    MESH_TUN_SHORT_WRITE,
    MESH_TUN_BAD_FRAME,
    MESH_TUN_CLOSED,
    MESH_TUN_ERROR,
    MESH_TUN_STOPPED
};

enum mesh_tun_conflict {
    MESH_TUN_CONFLICT_CLEAR,
    MESH_TUN_CONFLICT_OVERLAP,
    MESH_TUN_CONFLICT_UNCERTAIN
};

struct mesh_tun_l3 {
    uint8_t ipv4[4];
    uint8_t ipv4_prefix;
    uint8_t ipv6[16];
    uint8_t ipv6_prefix;
    bool enable_ipv6;
    uint32_t mtu;
};

struct mesh_tun_error {
    const char *operation; /* Static string, or NULL on success. */
    unsigned long native_code;
};

struct mesh_tun_l3_result {
    enum mesh_tun_status status;
    enum mesh_tun_conflict conflict;
    bool ipv4_ready;
    bool ipv6_ready;
};

/*
 * Start with self == NULL. The owner opens, configures once, starts I/O,
 * wakes the reader to stop, joins all I/O, then closes. Close clears self.
 * An overlap or uncertain route snapshot blocks L3 changes. A failed initial
 * configuration releases the owned native resources and leaves an inert self.
 * The caller must still call close to free self and may then open a new device.
 * Default routes do not count as overlaps.
 *
 * One reader and one writer may use the device concurrently. Each operation
 * The maximum packet length is 65535 bytes.
 * handles one packet. A short write must never be continued as a second
 * packet. An undersized read buffer drops that packet with BAD_FRAME.
 * wait_ready blocks for readable data or the persistent stop signal.
 * Write backpressure is reported by write_packet as AGAIN.
 */
struct mesh_tun_device_port {
    void *self;
    enum mesh_tun_status (*open)(void **self, struct mesh_tun_error *error);
    void (*close)(void **self);
    struct mesh_tun_l3_result (*configure_l3)(void *self,
        const struct mesh_tun_l3 *config, struct mesh_tun_error *error);
    enum mesh_tun_conflict (*inspect_conflicts)(void *self,
        const struct mesh_tun_l3 *config, struct mesh_tun_error *error);
    enum mesh_tun_status (*read_packet)(void *self, uint8_t *packet,
        size_t capacity, size_t *length);
    enum mesh_tun_status (*write_packet)(void *self, const uint8_t *packet,
        size_t length);
    enum mesh_tun_status (*wait_ready)(void *self);
    enum mesh_tun_status (*wake)(void *self);
};

#endif

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Share packet, prefix, configuration, and POSIX I/O helpers among native TUN adapters.
 */
#ifndef ZCL_ADAPTERS_MESH_TUN_DEVICE_INTERNAL_H
#define ZCL_ADAPTERS_MESH_TUN_DEVICE_INTERNAL_H

#include "adapters/outbound/network/mesh_tun_device.h"

enum { MESH_TUN_PACKET_MAX = 65535, MESH_TUN_UTUN_HEADER_SIZE = 4 };

struct mesh_tun_l3_ops {
    enum mesh_tun_conflict (*inspect)(void *, const struct mesh_tun_l3 *,
                                      struct mesh_tun_error *);
    bool (*apply_family)(void *, const struct mesh_tun_l3 *, bool,
                         struct mesh_tun_error *);
    bool (*finish)(void *, const struct mesh_tun_l3 *, struct mesh_tun_error *);
    void (*reset)(void *);
};

enum mesh_tun_status mesh_tun_fail(struct mesh_tun_error *error,
                                   const char *operation, unsigned long code);
unsigned mesh_tun_packet_version(const uint8_t *packet, size_t length);
bool mesh_tun_l3_valid(const struct mesh_tun_l3 *config);
bool mesh_tun_prefix_overlap(const uint8_t *left, unsigned left_bits,
                             const uint8_t *right, unsigned right_bits);
void mesh_tun_prefix_address(uint8_t *network, const uint8_t *address,
                             size_t size, unsigned bits);
struct mesh_tun_l3_result mesh_tun_apply_l3(void *self, bool configured,
    const struct mesh_tun_l3 *config, struct mesh_tun_error *error,
    const struct mesh_tun_l3_ops *ops);

#if defined(__APPLE__)
#include <net/if.h>
#include <sys/socket.h>

struct mesh_tun_utun {
    int fd;
    int stop[2];
    unsigned int if_index;
    bool configured;
    char name[IFNAMSIZ];
    uint8_t receive[MESH_TUN_PACKET_MAX + MESH_TUN_UTUN_HEADER_SIZE + 1];
    uint8_t send[MESH_TUN_PACKET_MAX + MESH_TUN_UTUN_HEADER_SIZE];
};

void mesh_tun_utun_raise_socket_buffer(int fd, int option,
    int (*get_option)(int, int, int, void *, socklen_t *),
    int (*set_option)(int, int, int, const void *, socklen_t));
enum mesh_tun_conflict mesh_tun_utun_inspect_routes(unsigned int if_index,
    const struct mesh_tun_l3 *config, struct mesh_tun_error *error);
bool mesh_tun_utun_verify_route(unsigned int if_index, const struct mesh_tun_l3 *config,
                               bool ipv6, struct mesh_tun_error *error);
#endif

#if !defined(_WIN32)
#include <sys/types.h>

bool mesh_tun_posix_set_fd_flags(int fd);
bool mesh_tun_posix_open_stop_pipe(int fds[2]);
enum mesh_tun_status mesh_tun_posix_read_status(ssize_t received);
enum mesh_tun_status mesh_tun_posix_write_status(ssize_t sent, size_t length);
enum mesh_tun_status mesh_tun_posix_wait(int device_fd, int stop_fd);
enum mesh_tun_status mesh_tun_posix_wake(int stop_fd);
#endif

#endif

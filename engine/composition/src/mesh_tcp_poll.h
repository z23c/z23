/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: private poll snapshot and worker lifecycle for mesh TCP tunnels. */
#ifndef ZCL_MESH_TCP_POLL_H
#define ZCL_MESH_TCP_POLL_H

#include "config/mesh_stream.h"
#include "config/mesh_tunnel.h"
#include "platform/socket_compat.h"

/* A detached socket retired during snapshot construction stays pinned while
 * its replacement can already be published by the live stream visitor. */
#define MESH_TCP_POLL_CAP (1u + MESH_TUNNEL_LISTENERS_MAX + 2u * MESH_STREAM_TABLE_MAX)

struct mesh_tcp_poll_set {
    platform_socket_pollfd fds[MESH_TCP_POLL_CAP];
    bool retired[MESH_TCP_POLL_CAP];
    size_t count;
};

struct mesh_tcp_poll_ops {
    /* Return the next monotonic deadline in milliseconds, or -1 if absent. */
    int64_t (*snapshot)(struct mesh_tcp_poll_set *set);
    void (*dispatch)(struct mesh_tcp_poll_set *set);
};

bool mesh_tcp_poll_start(const struct mesh_tcp_poll_ops *ops);
/* A false result leaves the worker's resources owned for a later stop. */
bool mesh_tcp_poll_stop(void);
bool mesh_tcp_poll_running(void);
void mesh_tcp_poll_wake(void);

/* The caller's listener/stream lock protects the fd and its index. A
 * descriptor in the active snapshot stays open until dispatch returns. */
size_t mesh_tcp_poll_add(struct mesh_tcp_poll_set *set,
                        platform_socket_t fd, short events);
short mesh_tcp_poll_events(const struct mesh_tcp_poll_set *set,
                           platform_socket_t fd, size_t index);
void mesh_tcp_poll_retire(platform_socket_t *fd, size_t index);

void mesh_tcp_socket_close(platform_socket_t *fd);
platform_socket_t mesh_tcp_bind_loopback(uint16_t port, uint16_t *bound);
platform_socket_t mesh_tcp_accept_loopback(platform_socket_t listener);
enum mesh_tunnel_refusal mesh_tcp_connect_loopback(
    uint16_t port, platform_socket_t *fd, bool *connecting);
bool mesh_tcp_connect_ready(platform_socket_t fd, short events);
bool mesh_tcp_socket_retry_later(void);

#ifdef ZCL_TESTING
bool mesh_tcp_poll_test_wait_armed(void);
bool mesh_tcp_poll_test_stopped(void);
void mesh_tcp_poll_test_turn(const struct mesh_tcp_poll_ops *ops);
void mesh_tcp_poll_test_first_event(const struct mesh_tcp_poll_ops *ops,
                                    short events);
#endif

#endif

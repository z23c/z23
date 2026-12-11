/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * A gamelink datagram seam over one real, non-blocking IPv4 UDP socket on
 * 127.0.0.1, for tests and measurements that run below the NAT layer. */
#ifndef ZCL_TEST_DIRECTLINK_UDP_H
#define ZCL_TEST_DIRECTLINK_UDP_H

#include "gamelink/gamelink.h"
#include "platform/socket_compat.h"

#include <stdbool.h>
#include <string.h>

struct udp_end {
    intptr_t sock;
    uint16_t port;
};

static inline bool udp_end_open(struct udp_end *end)
{
    memset(end, 0, sizeof *end);
    platform_socket_t sock = platform_socket_open(AF_INET, SOCK_DGRAM, 0, true, true);
    end->sock = (intptr_t)sock;
    if (sock == PLATFORM_SOCKET_INVALID)
        return false;
    struct sockaddr_in local;
    memset(&local, 0, sizeof local);
    local.sin_family = AF_INET;
    if (platform_socket_parse_address(AF_INET, "127.0.0.1", &local.sin_addr) != 1 ||
        platform_socket_bind(sock, (const struct sockaddr *)&local,
                             sizeof local) != 0)
        return false;
    struct sockaddr_in bound;
    size_t bound_size = sizeof bound;
    memset(&bound, 0, sizeof bound);
    if (platform_socket_local_address(sock, (struct sockaddr *)&bound,
                                      &bound_size) != 0)
        return false;
    end->port = ntohs(bound.sin_port);
    return true;
}

static inline void udp_end_close(struct udp_end *end)
{
    if ((platform_socket_t)end->sock != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_close((platform_socket_t)end->sock);
    end->sock = (intptr_t)PLATFORM_SOCKET_INVALID;
}

static inline struct gamelink_ops udp_ops(struct udp_end *end)
{
    return gamelink_udp_ops(&end->sock);
}

#endif /* ZCL_TEST_DIRECTLINK_UDP_H */

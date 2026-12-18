/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: encode Z23A frames and run deadline-bounded nonblocking exchanges.
 */

#include "command/ops_storage_assets_swarm.h"

#include "base/serialize_le.h"
#include "platform/clock.h"

int64_t av_sw_now_ms(void)
{
    return clock_now_monotonic_ns() / 1000000;
}

void av_sw_header_write(uint8_t *header, uint8_t op, uint32_t len)
{
    memcpy(header, "Z23A", 4);
    header[4] = AV_SW_VERSION;
    header[5] = op;
    zcl_write_u16_le(header + 6, 0);
    zcl_write_u32_le(header + 8, len);
}

bool av_sw_header_read(const uint8_t *header, uint8_t *op, uint32_t *len)
{
    *op = header[5];
    *len = zcl_read_u32_le(header + 8);
    return memcmp(header, "Z23A", 4) == 0 && header[4] == AV_SW_VERSION &&
           zcl_read_u16_le(header + 6) == 0 && *len <= AV_SW_MAX_PAYLOAD;
}

static bool av_sw_parse_port(const char *p, const char *end, uint16_t *port)
{
    if (end - p < 1 || end - p > 5)
        return false;
    unsigned value = 0;
    for (; p < end; p++) {
        if (*p < '0' || *p > '9')
            return false;
        value = value * 10u + (unsigned)(*p - '0');
    }
    if (!value || value > UINT16_MAX)
        return false;
    *port = (uint16_t)value;
    return true;
}

bool av_sw_split_endpoint(const char *spec, size_t len, char host[256],
                          uint16_t *port)
{
    if (!len || len >= AV_SW_ENDPOINT_CAP)
        return false;
    const char *end = spec + len;
    bool bracketed = spec[0] == '[';
    if (bracketed)
        spec++;
    const char *stop = memchr(spec, bracketed ? ']' : ':', (size_t)(end - spec));
    if (!stop || stop == spec || stop - spec >= 256)
        return false;
    const char *sep = stop + bracketed;
    if (sep == end || *sep != ':' || !av_sw_parse_port(sep + 1, end, port))
        return false;
    size_t size = (size_t)(stop - spec);
    const char *allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-%:";
    if (strspn(spec, allowed) < size)
        return false;
    memcpy(host, spec, size);
    host[size] = '\0';
    return true;
}

bool av_sw_valid_endpoint(const char *spec)
{
    char host[256];
    uint16_t port;
    return spec && av_sw_split_endpoint(spec, strlen(spec), host, &port);
}

bool av_sw_resolve(const char *host, uint16_t port, struct av_sw_endpoint *ep)
{
    static const uint8_t mapped[12] = { [10] = 0xff, [11] = 0xff };
    uint8_t ip[16];
    if (!platform_socket_resolve_ip(host, ip))
        return false;
    memset(ep, 0, sizeof(*ep));
    if (memcmp(ip, mapped, sizeof(mapped)) == 0) {
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
        memcpy(&addr.sin_addr, ip + 12, 4);
        memcpy(&ep->addr, &addr, sizeof(addr));
        ep->len = sizeof(addr);
    } else {
        struct sockaddr_in6 addr = { .sin6_family = AF_INET6, .sin6_port = htons(port) };
        memcpy(&addr.sin6_addr, ip, 16);
        memcpy(&ep->addr, &addr, sizeof(addr));
        ep->len = sizeof(addr);
    }
    return true;
}

platform_socket_t av_sw_listen(const char *host, uint16_t *port)
{
    struct sockaddr_storage addr;
    socklen_t len;
    if (!platform_socket_listen_address(host, *port, false, &addr, &len))
        return PLATFORM_SOCKET_INVALID;
    platform_socket_t fd = platform_socket_open(addr.ss_family, SOCK_STREAM,
                                                IPPROTO_TCP, true, true);
    if (fd == PLATFORM_SOCKET_INVALID)
        return fd;
    char name[PLATFORM_IPV6_ADDRESS_TEXT_SIZE];
    (void)platform_socket_set_reuse_address(fd, true);
    if (platform_socket_bind(fd, (const struct sockaddr *)&addr, len) != 0 ||
        platform_socket_listen(fd, AV_SW_CLIENTS) != 0 ||
        !platform_socket_local_name(fd, name, sizeof(name), port))
        av_sw_close(&fd);
    return fd;
}

static enum av_sw_result av_sw_advance(int result, size_t len, size_t *pos)
{
    if (result > 0) {
        *pos += (size_t)result;
        return *pos == len ? AV_SW_DONE : AV_SW_PENDING;
    }
    if (result < 0) {
        int error = platform_socket_last_error();
        if (platform_socket_error_interrupted(error) ||
            platform_socket_error_would_block(error))
            return AV_SW_PENDING;
    }
    return AV_SW_FAILED;
}

enum av_sw_result av_sw_recv(platform_socket_t fd, uint8_t *buf, size_t len,
                            size_t *pos)
{
    if (*pos == len)
        return AV_SW_DONE;
    return av_sw_advance(platform_socket_receive(fd, buf + *pos, len - *pos),
                         len, pos);
}

enum av_sw_result av_sw_send(platform_socket_t fd, uint8_t *buf, size_t len,
                            size_t *pos)
{
    if (*pos == len)
        return AV_SW_DONE;
    return av_sw_advance(platform_socket_send(fd, buf + *pos, len - *pos),
                         len, pos);
}

void av_sw_close(platform_socket_t *fd)
{
    if (*fd != PLATFORM_SOCKET_INVALID)
        (void)platform_socket_close(*fd);
    *fd = PLATFORM_SOCKET_INVALID;
}

int av_sw_poll(platform_socket_pollfd *fds, size_t count, int ms)
{
    int result = platform_socket_poll(fds, count, ms);
    if (result < 0 && platform_socket_error_interrupted(platform_socket_last_error()))
        return 0;
    return result;
}

void av_sw_rpc_start(struct av_sw_rpc *rpc, const struct av_sw_endpoint *ep,
                     uint8_t op, const void *payload, size_t len,
                     uint8_t *body, size_t capacity)
{
    rpc->fd = PLATFORM_SOCKET_INVALID;
    if (len > AV_SW_REQ_MAX)
        return;
    rpc->body = body;
    rpc->capacity = capacity;
    rpc->expected = op | AV_SW_REPLY;
    rpc->phase = AV_SW_CONNECT;
    rpc->started = av_sw_now_ms();
    rpc->len = AV_SW_HEADER + len;
    rpc->pos = 0;
    av_sw_header_write(rpc->request, op, (uint32_t)len);
    if (len)
        memcpy(rpc->request + AV_SW_HEADER, payload, len);
    rpc->fd = platform_socket_open(ep->addr.ss_family, SOCK_STREAM, IPPROTO_TCP,
                                   true, true);
    if (rpc->fd == PLATFORM_SOCKET_INVALID)
        return;
    platform_socket_connect_fail_fast(rpc->fd);
    if (platform_socket_connect(rpc->fd, (const struct sockaddr *)&ep->addr,
                                ep->len) == 0)
        rpc->phase = AV_SW_SEND;
    else if (!platform_socket_error_in_progress(platform_socket_last_error()))
        av_sw_close(&rpc->fd);
}

short av_sw_rpc_events(const struct av_sw_rpc *rpc)
{
    return rpc->phase < AV_SW_READ_HEADER ? PLATFORM_SOCKET_POLL_WRITE :
                                           PLATFORM_SOCKET_POLL_READ;
}

static enum av_sw_result av_sw_rpc_header(struct av_sw_rpc *rpc)
{
    enum av_sw_result result = av_sw_recv(rpc->fd, rpc->header, AV_SW_HEADER,
                                         &rpc->pos);
    if (result != AV_SW_DONE)
        return result;
    uint8_t op;
    uint32_t len;
    if (!av_sw_header_read(rpc->header, &op, &len) || op != rpc->expected ||
        len > rpc->capacity || len == 0)
        return AV_SW_FAILED;
    rpc->phase = AV_SW_READ_BODY;
    rpc->pos = 0;
    rpc->len = len;
    return AV_SW_PENDING;
}

enum av_sw_result av_sw_rpc_step(struct av_sw_rpc *rpc, short events,
                                 int64_t now)
{
    if (rpc->fd == PLATFORM_SOCKET_INVALID || now - rpc->started >= AV_SW_TIMEOUT_MS)
        return AV_SW_FAILED;
    if (!(events & av_sw_rpc_events(rpc)))
        return events ? AV_SW_FAILED : AV_SW_PENDING;
    if (rpc->phase == AV_SW_CONNECT) {
        int error = 0;
        if (platform_socket_pending_error(rpc->fd, &error) != 0 || error)
            return AV_SW_FAILED;
        rpc->phase = AV_SW_SEND;
    }
    if (rpc->phase == AV_SW_SEND) {
        enum av_sw_result result = av_sw_send(rpc->fd, rpc->request, rpc->len,
                                             &rpc->pos);
        if (result != AV_SW_DONE)
            return result;
        rpc->phase = AV_SW_READ_HEADER;
        rpc->pos = 0;
        return AV_SW_PENDING;
    }
    if (rpc->phase == AV_SW_READ_HEADER)
        return av_sw_rpc_header(rpc);
    return av_sw_recv(rpc->fd, rpc->body, rpc->len, &rpc->pos);
}

bool av_sw_rpc_wait(struct av_sw_rpc *rpc)
{
    enum av_sw_result result = AV_SW_PENDING;
    while (result == AV_SW_PENDING && rpc->fd != PLATFORM_SOCKET_INVALID) {
        int64_t left = AV_SW_TIMEOUT_MS - (av_sw_now_ms() - rpc->started);
        if (left <= 0)
            break;
        platform_socket_pollfd fd = { .fd = rpc->fd, .events = av_sw_rpc_events(rpc) };
        if (av_sw_poll(&fd, 1, (int)left) < 0)
            break;
        result = av_sw_rpc_step(rpc, fd.revents, av_sw_now_ms());
    }
    av_sw_close(&rpc->fd);
    return result == AV_SW_DONE;
}

bool av_sw_pong(const struct av_sw_rpc *rpc, uint32_t *collections,
                uint32_t *blobs)
{
    if (rpc->len != AV_SW_PONG ||
        zcl_read_u32_le(rpc->body + 8) != AV_SW_VERSION)
        return false;
    if (collections)
        *collections = zcl_read_u32_le(rpc->body);
    if (blobs)
        *blobs = zcl_read_u32_le(rpc->body + 4);
    return true;
}

bool av_swarm_ping_peer(const char *host_port, uint32_t *rtt_ms_out,
                        uint32_t *collections_out, uint32_t *blobs_out)
{
    struct av_sw_endpoint ep;
    char host[256];
    uint16_t port;
    if (!host_port || !av_sw_split_endpoint(host_port, strlen(host_port), host, &port) ||
        !av_sw_resolve(host, port, &ep))
        return false;
    struct av_sw_rpc rpc;
    uint8_t pong[AV_SW_PONG];
    av_sw_rpc_start(&rpc, &ep, AV_SW_PING, NULL, 0, pong, sizeof(pong));
    if (!av_sw_rpc_wait(&rpc) || !av_sw_pong(&rpc, collections_out, blobs_out))
        return false;
    if (rtt_ms_out)
        *rtt_ms_out = (uint32_t)(av_sw_now_ms() - rpc.started);
    return true;
}

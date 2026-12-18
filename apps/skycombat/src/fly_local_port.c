/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/fly_local_port.h"

#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

enum {
    LOCAL_VERSION = 1, LOCAL_MATCH_VERSION = 2, LOCAL_HEADER = 12,
    LOCAL_HELLO = 1, LOCAL_JOIN, LOCAL_ROSTER, LOCAL_INPUT,
    LOCAL_CHECKPOINT, LOCAL_STATUS, LOCAL_LEAVE, LOCAL_POSE,
    LOCAL_REMOTE_INPUT, LOCAL_SNAPSHOT, LOCAL_FINAL,
};

struct local_reply {
    uint8_t bytes[FLY_LOCAL_MAX_RECORD];
    size_t len;
};

static void local_put(uint8_t *p, size_t width, uint64_t value)
{
    for (size_t i = 0; i < width; ++i) {
        p[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t local_get(const uint8_t *p, size_t width)
{
    uint64_t value = 0;
    for (size_t i = width; i > 0; --i)
        value = (value << 8) | p[i - 1];
    return value;
}

void fly_local_close(struct fly_local_port *port)
{
    if (port->io.drop)
        port->io.drop(port->io.ctx);
    *port = (struct fly_local_port){0};
}

static enum fly_local_status local_failed(struct fly_local_port *port,
    enum fly_local_status result)
{
    fly_local_close(port);
    return result;
}

static enum fly_local_status local_validate_reply(struct fly_local_port *port,
    uint8_t version, const struct local_reply *reply)
{
    if (reply->len > sizeof reply->bytes)
        return local_failed(port, FLY_LOCAL_TOO_LARGE);
    if (reply->len < LOCAL_HEADER ||
        local_get(reply->bytes + 2, 2) != reply->len - LOCAL_HEADER)
        return local_failed(port, FLY_LOCAL_INVALID);
    if (reply->bytes[0] != version)
        return local_failed(port, FLY_LOCAL_VERSION_REFUSED);
    if (reply->bytes[1] != LOCAL_STATUS)
        return FLY_LOCAL_OK;
    if (reply->len != LOCAL_HEADER + 1 || local_get(reply->bytes + 4, 8) ||
        reply->bytes[LOCAL_HEADER] > FLY_LOCAL_RESULT_MISMATCH)
        return local_failed(port, FLY_LOCAL_INVALID);
    enum fly_local_status status = (enum fly_local_status)reply->bytes[LOCAL_HEADER];
    if (status == FLY_LOCAL_LEFT || status == FLY_LOCAL_DISCONNECTED ||
        status == FLY_LOCAL_PEER_REFUSED)
        port->joined = false;
    return status;
}

static enum fly_local_status local_exchange(struct fly_local_port *port,
    uint8_t kind, uint32_t epoch, uint32_t tick, const uint8_t *body, size_t body_len,
    struct local_reply *reply)
{
    if (!port->io.exchange || !port->io.drop)
        return FLY_LOCAL_OFFLINE;

    uint8_t version = kind == LOCAL_HELLO ? 0 :
        (port->role ? LOCAL_MATCH_VERSION : LOCAL_VERSION);
    uint8_t request[FLY_LOCAL_MAX_RECORD] = {version, kind};
    local_put(request + 2, 2, body_len);
    local_put(request + 4, 4, epoch);
    local_put(request + 8, 4, tick);
    if (body_len) memcpy(request + LOCAL_HEADER, body, body_len);
    reply->len = 0;
    if (!port->io.exchange(port->io.ctx, request, LOCAL_HEADER + (size_t)body_len,
                           reply->bytes, sizeof reply->bytes, &reply->len))
        return local_failed(port, FLY_LOCAL_DISCONNECTED);
    return local_validate_reply(port, version, reply);
}

static enum fly_local_status local_negotiate(struct fly_local_port *port)
{
    struct local_reply reply;
    const uint8_t version = port->role ? LOCAL_MATCH_VERSION : LOCAL_VERSION;
    enum fly_local_status result = local_exchange(port, LOCAL_HELLO, 0, 0,
                                                  &version, 1, &reply);
    if (result != FLY_LOCAL_OK)
        return result;
    if (reply.bytes[1] != LOCAL_STATUS)
        return local_failed(port, FLY_LOCAL_INVALID);
    port->negotiated = true;
    return FLY_LOCAL_OK;
}

static enum fly_local_status local_roster(struct fly_local_port *port, const struct local_reply *reply)
{
    if (reply->bytes[1] != LOCAL_ROSTER || reply->len != LOCAL_HEADER + 12)
        return local_failed(port, FLY_LOCAL_INVALID);
    const uint8_t *roster = reply->bytes + LOCAL_HEADER;
    uint32_t epoch = (uint32_t)local_get(reply->bytes + 4, 4);
    if (!epoch || local_get(roster, 4) != FLY_SIM_REVISION ||
        roster[8] != FLY_STEP_HZ || roster[9] != FLY_PILOT_SLOTS ||
        roster[10] >= FLY_PILOT_SLOTS || roster[11] >= FLY_PILOT_SLOTS)
        return local_failed(port, FLY_LOCAL_INVALID);

    port->config = (struct fly_config){
        .simulation_revision = FLY_SIM_REVISION,
        .seed = (uint32_t)local_get(roster + 4, 4),
        .epoch = epoch,
        .host_slot = roster[10],
    };
    port->next_tick = (uint32_t)local_get(reply->bytes + 8, 4);
    port->slot = roster[11];
    if (port->role && (port->slot == port->config.host_slot) != (port->role == FLY_LOCAL_HOST))
        return local_failed(port, FLY_LOCAL_INVALID);
    port->joined = true;
    return FLY_LOCAL_OK;
}

enum fly_local_status fly_local_join(struct fly_local_port *port)
{
    if (port->joined)
        return FLY_LOCAL_BUSY;
    if (!port->negotiated) {
        enum fly_local_status status = local_negotiate(port);
        if (status != FLY_LOCAL_OK) return status;
    }
    uint8_t body[5] = {(uint8_t)port->role};
    local_put(body + 1, 4, port->content);
    struct local_reply reply;
    enum fly_local_status status = local_exchange(port, LOCAL_JOIN, 0, 0, body,
        port->role ? sizeof body : 0, &reply);
    return status == FLY_LOCAL_OK ? local_roster(port, &reply) : status;
}

static enum fly_local_status local_unjoined(const struct fly_local_port *port)
{
    return port->io.exchange ? FLY_LOCAL_DISCONNECTED : FLY_LOCAL_OFFLINE;
}

enum fly_local_status fly_local_input(struct fly_local_port *port,
    uint32_t tick, uint64_t actions)
{
    if (!port->joined)
        return local_unjoined(port);
    if (tick < port->next_tick || tick == UINT32_MAX)
        return FLY_LOCAL_STALE;

    struct local_reply reply;
    uint8_t body[8];
    local_put(body, sizeof body, actions);
    enum fly_local_status result = local_exchange(port, LOCAL_INPUT,
        port->config.epoch, tick, body, sizeof body, &reply);
    if (result != FLY_LOCAL_OK)
        return result;
    if (reply.bytes[1] != LOCAL_STATUS)
        return local_failed(port, FLY_LOCAL_INVALID);
    port->next_tick = tick + 1u;
    return FLY_LOCAL_OK;
}

static bool local_match_event(uint8_t kind, const uint8_t *body, size_t len,
    struct fly_local_event *out)
{
    if (kind == LOCAL_REMOTE_INPUT && len == 8) {
        out->kind = FLY_LOCAL_REMOTE_INPUT;
        out->body.actions = local_get(body, 8);
    } else if (kind == LOCAL_SNAPSHOT && len && len <= FLY_LOCAL_SNAPSHOT_BYTES) {
        out->kind = FLY_LOCAL_SNAPSHOT;
        out->body.snapshot.len = len;
        memcpy(out->body.snapshot.bytes, body, len);
    } else if (kind == LOCAL_FINAL && len == 16) {
        out->kind = FLY_LOCAL_CONFIRMED;
        out->body.score = (struct fly_local_score){
            (uint32_t)local_get(body, 4), (uint32_t)local_get(body + 4, 4),
            local_get(body + 8, 8),
        };
    } else return false;
    return true;
}

static bool local_event(const struct local_reply *reply, struct fly_local_event *out)
{
    const uint8_t *body = reply->bytes + LOCAL_HEADER;
    size_t len = reply->len - LOCAL_HEADER;
    uint8_t kind = reply->bytes[1];
    out->tick = (uint32_t)local_get(reply->bytes + 8, 4);
    if (kind >= LOCAL_REMOTE_INPUT)
        return local_match_event(kind, body, len, out);
    if (kind == LOCAL_CHECKPOINT && len == 8) {
        out->kind = FLY_LOCAL_CHECKPOINT;
        out->body.hash = local_get(body, 8);
        return true;
    }
    if (kind != LOCAL_POSE || !len || body[0] > FLY_LOCAL_MAX_POSES ||
        len != 1 + (size_t)body[0] * FLY_LOCAL_POSE_BYTES)
        return false;
    out->kind = FLY_LOCAL_POSE;
    out->body.pose.count = body[0];
    memcpy(out->body.pose.rows, body + 1, len - 1);
    return true;
}

static enum fly_local_status local_send_match(struct fly_local_port *port,
    uint8_t kind, uint32_t tick, const uint8_t *body, size_t len)
{
    if (!port->joined || !port->role) return FLY_LOCAL_DISCONNECTED;
    struct local_reply reply;
    enum fly_local_status status = local_exchange(port, kind, port->config.epoch,
        tick, body, len, &reply);
    if (status == FLY_LOCAL_OK && reply.bytes[1] != LOCAL_STATUS)
        return local_failed(port, FLY_LOCAL_INVALID);
    return status;
}

enum fly_local_status fly_local_snapshot(struct fly_local_port *port,
    uint32_t tick, const uint8_t *packet, size_t len)
{
    if (!packet || !len || len > FLY_LOCAL_SNAPSHOT_BYTES) return FLY_LOCAL_INVALID;
    return local_send_match(port, LOCAL_SNAPSHOT, tick, packet, len);
}

enum fly_local_status fly_local_finish(struct fly_local_port *port,
    uint32_t tick, const struct fly_local_score *score)
{
    uint8_t body[16];
    local_put(body, 4, score->red);
    local_put(body + 4, 4, score->blue);
    local_put(body + 8, 8, score->digest);
    return local_send_match(port, LOCAL_FINAL, tick, body, sizeof body);
}

#if defined(_WIN32)
static bool local_socket_exchange(void *ctx, const uint8_t *request,
    size_t request_len, uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
    HANDLE pipe = ((struct fly_local_port *)ctx)->endpoint;
    DWORD count;
    const ULONGLONG start = GetTickCount64();
    if (!WriteFile(pipe, request, (DWORD)request_len, &count, NULL) ||
        count != request_len)
        return false;
    while (GetTickCount64() - start < 250) {
        if (ReadFile(pipe, reply, (DWORD)reply_cap, &count, NULL)) {
            *reply_len = count;
            return count != 0;
        }
        if (GetLastError() != ERROR_NO_DATA)
            return false;
        Sleep(1);
    }
    return false;
}

static void local_socket_drop(void *ctx)
{
    (void)CloseHandle(((struct fly_local_port *)ctx)->endpoint);
}

static bool local_socket_private(HANDLE pipe)
{
    DWORD flags, peer;
    DWORD mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    return pipe && pipe != INVALID_HANDLE_VALUE &&
        GetNamedPipeInfo(pipe, &flags, NULL, NULL, NULL) &&
        (flags & (PIPE_SERVER_END | PIPE_TYPE_MESSAGE)) == (PIPE_SERVER_END | PIPE_TYPE_MESSAGE) &&
        GetNamedPipeClientProcessId(pipe, &peer) &&
        SetHandleInformation(pipe, HANDLE_FLAG_INHERIT, 0) &&
        SetNamedPipeHandleState(pipe, &mode, NULL, NULL);
}
#else
static bool local_socket_exchange(void *ctx, const uint8_t *request,
    size_t request_len, uint8_t *reply, size_t reply_cap, size_t *reply_len)
{
    int fd = ((struct fly_local_port *)ctx)->endpoint;
    int flags = MSG_DONTWAIT;
#if defined(MSG_NOSIGNAL)
    flags |= MSG_NOSIGNAL;
#endif
    if (send(fd, request, request_len, flags) != (ssize_t)request_len)
        return false;
    struct pollfd ready = {.fd = fd, .events = POLLIN};
    if (poll(&ready, 1, 250) != 1 || !(ready.revents & POLLIN))
        return false;
    struct iovec iov = {.iov_base = reply, .iov_len = reply_cap};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    ssize_t n = recvmsg(fd, &msg, MSG_DONTWAIT);
    if (n <= 0 || (msg.msg_flags & MSG_TRUNC)) return false;
    *reply_len = (size_t)n;
    return true;
}

static void local_socket_drop(void *ctx)
{
    (void)close(((struct fly_local_port *)ctx)->endpoint);
}

static bool local_socket_private(int fd)
{
    struct sockaddr_storage peer;
    socklen_t size = sizeof peer;
    int kind;
    socklen_t kind_size = sizeof kind;
    if (fd <= STDERR_FILENO ||
        getpeername(fd, (struct sockaddr *)&peer, &size) || peer.ss_family != AF_UNIX ||
        getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &kind_size) || kind != SOCK_SEQPACKET)
        return false;
#if defined(SO_NOSIGPIPE)
    const int enabled = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof enabled)) return false;
#endif
    return fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
}
#endif

bool fly_local_bind_socket(struct fly_local_port *port, fly_local_endpoint endpoint,
    enum fly_local_role role, uint32_t content)
{
    if (port->io.exchange || !content ||
        (role != FLY_LOCAL_HOST && role != FLY_LOCAL_JOINER) ||
        !local_socket_private(endpoint))
        return false;
    *port = (struct fly_local_port){
        .role = role, .content = content, .endpoint = endpoint,
        .io = {local_socket_exchange, local_socket_drop, port},
    };
    return true;
}

enum fly_local_status fly_local_poll(struct fly_local_port *port,
    struct fly_local_event *out)
{
    if (!port->negotiated)
        return local_unjoined(port);
    struct local_reply reply;
    enum fly_local_status result = local_exchange(port, LOCAL_STATUS, 0, 0, NULL, 0, &reply);
    if (result != FLY_LOCAL_OK)
        return result;
    struct fly_local_event event = {0};
    if (reply.bytes[1] != LOCAL_STATUS) {
        if (!port->config.epoch || local_get(reply.bytes + 4, 4) != port->config.epoch ||
            !local_event(&reply, &event))
            return local_failed(port, FLY_LOCAL_INVALID);
    }
    *out = event;
    return FLY_LOCAL_OK;
}

enum fly_local_status fly_local_leave(struct fly_local_port *port)
{
    if (!port->joined)
        return local_unjoined(port);
    struct local_reply reply;
    enum fly_local_status result = local_exchange(port, LOCAL_LEAVE,
        port->config.epoch, 0, NULL, 0, &reply);
    if (result == FLY_LOCAL_OK)
        return local_failed(port, FLY_LOCAL_INVALID);
    return result;
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bounded nonblocking Unix socket transport for local games. */

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "config/boot_mesh_game_bridge.h"

#if defined(__unix__) || defined(__APPLE__)
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define BRIDGE_TAG "net.mesh_game_bridge"
#define BRIDGE_HEADER 8u
#define BRIDGE_FRAME (BRIDGE_HEADER + MESH_GAME_BRIDGE_BODY_MAX)
#define BRIDGE_QUEUE 16u
#define BRIDGE_POLL_STEPS 32u

struct bridge_frame {
    uint8_t bytes[BRIDGE_FRAME];
    size_t len;
    bool unreliable;
};

struct mesh_game_bridge {
    int listener;
    int client;
    struct sockaddr_un addr;
    struct stat socket_identity;
    zcl_mutex_t mutex;
    bool (*receive)(void *, uint8_t, const uint8_t *, size_t);
    void (*disconnect)(void *);
    void *ctx;
    bool closing;
    uint8_t input[BRIDGE_FRAME];
    size_t input_used;
    size_t output_sent;
    size_t count;
    struct bridge_frame queue[BRIDGE_QUEUE];
};

static bool bridge_kind_valid(uint8_t kind)
{
    return kind >= MESH_GAME_BRIDGE_HELLO && kind <= MESH_GAME_BRIDGE_STATS;
}

static bool bridge_fd_setup(int fd)
{
    return fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 &&
           fcntl(fd, F_SETFL, O_NONBLOCK) == 0;
}

static int bridge_listener(void)
{
#if defined(__linux__)
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
#else
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
#endif
    if (fd < 0)
        return -1;
#if defined(SO_NOSIGPIPE)
    int one = 1;
    /* Accepted sockets inherit this on Darwin. */
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) {
        close(fd);
        return -1;
    }
#endif
    if (!bridge_fd_setup(fd)) {
        close(fd);
        return -1;
    }
    return fd;
}

static void bridge_unlink(struct mesh_game_bridge *bridge)
{
    struct stat current;
    if (lstat(bridge->addr.sun_path, &current) == 0 &&
        S_ISSOCK(current.st_mode) &&
        current.st_dev == bridge->socket_identity.st_dev &&
        current.st_ino == bridge->socket_identity.st_ino)
        unlink(bridge->addr.sun_path);
}

static bool bridge_bind(struct mesh_game_bridge *bridge)
{
    const char *path = bridge->addr.sun_path;
    if (bind(bridge->listener, (struct sockaddr *)&bridge->addr,
             sizeof(bridge->addr)) != 0)
        return false;
    if (lstat(path, &bridge->socket_identity) != 0)
        return false;
    if (!S_ISSOCK(bridge->socket_identity.st_mode) ||
        bridge->socket_identity.st_uid != geteuid()) {
        errno = EACCES;
        return false;
    }
    if (fchmodat(AT_FDCWD, path, 0600, AT_SYMLINK_NOFOLLOW) == 0 && listen(bridge->listener, 1) == 0)
        return true;
    int problem = errno;
    bridge_unlink(bridge);
    errno = problem;
    return false;
}

static struct mesh_game_bridge *bridge_open_unix(
    const char *path,
    bool (*receive)(void *, uint8_t, const uint8_t *, size_t),
    void (*disconnect)(void *), void *ctx)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    if (!path || !*path || !receive || strlen(path) >= sizeof(addr.sun_path)) {
        LOG_ERROR(BRIDGE_TAG, "Invalid game socket path or callback");
        return NULL;
    }
    memcpy(addr.sun_path, path, strlen(path) + 1);
    struct mesh_game_bridge *bridge = zcl_calloc(1, sizeof(*bridge), "game bridge");
    if (!bridge)
        return NULL;
    bridge->addr = addr;
    bridge->listener = bridge_listener();
    if (bridge->listener < 0 || !bridge_bind(bridge)) {
        LOG_ERROR(BRIDGE_TAG, "Could not open game socket %s: %s",
                  path, strerror(errno));
        if (bridge->listener >= 0)
            close(bridge->listener);
        free(bridge);
        return NULL;
    }
    bridge->client = -1;
    bridge->receive = receive;
    bridge->disconnect = disconnect;
    bridge->ctx = ctx;
    zcl_mutex_init(&bridge->mutex);
    return bridge;
}

static void bridge_detach(struct mesh_game_bridge *bridge)
{
    zcl_mutex_lock(&bridge->mutex);
    int fd = bridge->client;
    bridge->client = -1;
    bridge->closing = false;
    bridge->input_used = 0;
    bridge->output_sent = 0;
    bridge->count = 0;
    zcl_mutex_unlock(&bridge->mutex);
    if (fd >= 0) {
        close(fd);
        if (bridge->disconnect)
            bridge->disconnect(bridge->ctx);
    }
}

static void bridge_remove(struct mesh_game_bridge *bridge, size_t at)
{
    size_t following = --bridge->count - at;
    memmove(&bridge->queue[at], &bridge->queue[at + 1],
            following * sizeof(bridge->queue[0]));
}

static bool bridge_make_room(struct mesh_game_bridge *bridge, bool unreliable)
{
    if (bridge->count < BRIDGE_QUEUE)
        return true;
    /* Bytes of a partially written frame already belong to the stream. */
    size_t first = bridge->output_sent != 0 ? 1u : 0u;
    for (size_t i = first; i < bridge->count; ++i) {
        if (bridge->queue[i].unreliable) {
            bridge_remove(bridge, i);
            return true;
        }
    }
    if (!unreliable)
        bridge->closing = true;
    return false;
}

static bool bridge_send_unix(struct mesh_game_bridge *bridge, uint8_t kind,
                             const uint8_t *body, size_t len, bool unreliable)
{
    if (!bridge || !bridge_kind_valid(kind) ||
        len > MESH_GAME_BRIDGE_BODY_MAX || (len && !body))
        return false;
    unreliable = unreliable && kind == MESH_GAME_BRIDGE_RX;
    zcl_mutex_lock(&bridge->mutex);
    bool queued = bridge->client >= 0 && !bridge->closing &&
                  bridge_make_room(bridge, unreliable);
    if (queued) {
        struct bridge_frame *frame = &bridge->queue[bridge->count++];
        frame->len = BRIDGE_HEADER + len;
        frame->unreliable = unreliable;
        zcl_write_u32_le(frame->bytes, (uint32_t)len);
        frame->bytes[4] = kind;
        frame->bytes[5] = 0;
        zcl_write_u16_le(frame->bytes + 6, 0);
        if (len)
            memcpy(frame->bytes + BRIDGE_HEADER, body, len);
    }
    zcl_mutex_unlock(&bridge->mutex);
    return queued;
}

static bool bridge_same_uid(int fd)
{
#if defined(__linux__)
    struct ucred peer;
    socklen_t len = sizeof(peer);
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0 &&
           len == sizeof(peer) && peer.uid == geteuid();
#else
    uid_t uid;
    gid_t gid;
    return getpeereid(fd, &uid, &gid) == 0 && uid == geteuid();
#endif
}

static void bridge_accept(struct mesh_game_bridge *bridge)
{
    /* The resident Linux serving profile admits accept and fcntl. */
    int fd = accept(bridge->listener, NULL, NULL);
    if (fd < 0)
        return;
    if (bridge->client >= 0 || !bridge_fd_setup(fd) || !bridge_same_uid(fd)) {
        close(fd);
        return;
    }
    zcl_mutex_lock(&bridge->mutex);
    bridge->client = fd;
    zcl_mutex_unlock(&bridge->mutex);
}

static bool bridge_io_retry(void)
{
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

static bool bridge_flush_pending(struct mesh_game_bridge *bridge);

static bool bridge_read(struct mesh_game_bridge *bridge)
{
    uint8_t *input = bridge->input;
    size_t target = BRIDGE_HEADER;
    for (size_t step = 0; step < BRIDGE_POLL_STEPS; ++step) {
        if (bridge->input_used >= BRIDGE_HEADER) {
            uint32_t len = zcl_read_u32_le(input);
            if (len > MESH_GAME_BRIDGE_BODY_MAX || !bridge_kind_valid(input[4]) ||
                input[5] != 0 || zcl_read_u16_le(input + 6))
                return false;
            target = BRIDGE_HEADER + len;
            if (bridge->input_used == target) {
                if (!bridge->receive(bridge->ctx, input[4],
                                     input + BRIDGE_HEADER, len) ||
                    !bridge_flush_pending(bridge))
                    return false;
                bridge->input_used = 0;
                target = BRIDGE_HEADER;
            }
        }
        ssize_t n = recv(bridge->client, input + bridge->input_used,
                         target - bridge->input_used, 0);
        if (n <= 0)
            return n < 0 && bridge_io_retry();
        bridge->input_used += (size_t)n;
    }
    return true;
}

/* Called with the queue mutex held. */
static bool bridge_flush(struct mesh_game_bridge *bridge)
{
#if defined(MSG_NOSIGNAL)
    const int flags = MSG_NOSIGNAL;
#else
    const int flags = 0;
#endif
    for (size_t step = 0; step < BRIDGE_POLL_STEPS && bridge->count; ++step) {
        struct bridge_frame *frame = &bridge->queue[0];
        ssize_t n = send(bridge->client, frame->bytes + bridge->output_sent,
                         frame->len - bridge->output_sent, flags);
        if (n <= 0)
            return n < 0 && bridge_io_retry();
        bridge->output_sent += (size_t)n;
        if (bridge->output_sent == frame->len) {
            bridge->output_sent = 0;
            bridge_remove(bridge, 0);
        }
    }
    return true;
}

static bool bridge_flush_pending(struct mesh_game_bridge *bridge)
{
    zcl_mutex_lock(&bridge->mutex);
    bool connected = !bridge->closing && bridge_flush(bridge);
    zcl_mutex_unlock(&bridge->mutex);
    return connected;
}

static void bridge_poll_unix(struct mesh_game_bridge *bridge)
{
    if (!bridge)
        return;
    bridge_accept(bridge);
    if (bridge->client < 0)
        return;
    if (!bridge_flush_pending(bridge) || !bridge_read(bridge))
        bridge_detach(bridge);
}

static void bridge_close_unix(struct mesh_game_bridge *bridge)
{
    if (!bridge)
        return;
    bridge_detach(bridge);
    close(bridge->listener);
    bridge_unlink(bridge);
    zcl_mutex_destroy(&bridge->mutex);
    free(bridge);
}

#endif

struct mesh_game_bridge *mesh_game_bridge_open(
    const char *path,
    bool (*receive)(void *, uint8_t, const uint8_t *, size_t),
    void (*disconnect)(void *), void *ctx)
{
#if defined(__unix__) || defined(__APPLE__)
    return bridge_open_unix(path, receive, disconnect, ctx);
#else
    (void)path; (void)receive; (void)disconnect; (void)ctx;
    return NULL;
#endif
}

void mesh_game_bridge_poll(struct mesh_game_bridge *bridge)
{
#if defined(__unix__) || defined(__APPLE__)
    bridge_poll_unix(bridge);
#else
    (void)bridge;
#endif
}

bool mesh_game_bridge_send(struct mesh_game_bridge *bridge, uint8_t kind,
                           const uint8_t *body, size_t len, bool unreliable)
{
#if defined(__unix__) || defined(__APPLE__)
    return bridge_send_unix(bridge, kind, body, len, unreliable);
#else
    (void)bridge; (void)kind; (void)body; (void)len; (void)unreliable;
    return false;
#endif
}

void mesh_game_bridge_close(struct mesh_game_bridge *bridge)
{
#if defined(__unix__) || defined(__APPLE__)
    bridge_close_unix(bridge);
#else
    (void)bridge;
#endif
}

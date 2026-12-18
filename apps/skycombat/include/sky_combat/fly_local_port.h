/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef SKY_COMBAT_FLY_LOCAL_PORT_H
#define SKY_COMBAT_FLY_LOCAL_PORT_H

#include "sky_combat/fly_session.h"

#include <stddef.h>

enum {
    FLY_LOCAL_MAX_POSES = 32,
    FLY_LOCAL_POSE_BYTES = 64,
    FLY_LOCAL_MAX_RECORD = 12 + 1 + FLY_LOCAL_MAX_POSES * FLY_LOCAL_POSE_BYTES,
    FLY_LOCAL_SNAPSHOT_BYTES = 1200,
    FLY_LOCAL_OWNER_FD = 3,
};

enum fly_local_status {
    FLY_LOCAL_OK, FLY_LOCAL_OFFLINE, FLY_LOCAL_DISCONNECTED,
    FLY_LOCAL_PEER_REFUSED, FLY_LOCAL_FULL, FLY_LOCAL_VERSION_REFUSED,
    FLY_LOCAL_TOO_LARGE, FLY_LOCAL_INVALID, FLY_LOCAL_WRONG_EPOCH,
    FLY_LOCAL_BUSY, FLY_LOCAL_STALE, FLY_LOCAL_LEFT,
    FLY_LOCAL_CONTENT_MISMATCH, FLY_LOCAL_RESULT_MISMATCH,
};

enum fly_local_role { FLY_LOCAL_LEGACY, FLY_LOCAL_HOST, FLY_LOCAL_JOINER };

enum fly_local_event_kind {
    FLY_LOCAL_IDLE, FLY_LOCAL_CHECKPOINT, FLY_LOCAL_POSE,
    FLY_LOCAL_REMOTE_INPUT, FLY_LOCAL_SNAPSHOT, FLY_LOCAL_CONFIRMED,
};

struct fly_local_score {
    uint32_t red, blue;
    uint64_t digest;
};

struct fly_local_event {
    enum fly_local_event_kind kind;
    uint32_t tick;
    union {
        uint64_t hash;
        uint64_t actions;
        struct fly_local_score score;
        struct {
            size_t len;
            uint8_t bytes[FLY_LOCAL_SNAPSHOT_BYTES];
        } snapshot;
        struct {
            uint8_t count;
            uint8_t rows[FLY_LOCAL_MAX_POSES][FLY_LOCAL_POSE_BYTES];
        } pose;
    } body;
};

/* The owner-private carrier exchanges one complete bounded record per call.
 * A failure returns false. drop must close or detach the same connection,
 * including on an uncertain outcome. No carrier is required for offline play.
 * Calls are serialized on the app side and borrow the carrier context. */
struct fly_local_io {
    bool (*exchange)(void *ctx, const uint8_t *request, size_t request_len,
        uint8_t *reply, size_t reply_cap, size_t *reply_len);
    void (*drop)(void *ctx);
    void *ctx;
};

#if defined(_WIN32)
typedef void *fly_local_endpoint;
#else
typedef int fly_local_endpoint;
#endif

struct fly_local_port {
    struct fly_local_io io;
    struct fly_config config;
    uint32_t next_tick;
    uint32_t content;
    enum fly_local_role role;
    fly_local_endpoint endpoint;
    uint8_t slot;
    bool negotiated, joined;
};

/* Zero-initialized storage is offline. Bind by initializing io before use.
 * Rebinding is allowed after close, which detaches the carrier. */
enum fly_local_status fly_local_join(struct fly_local_port *port);
enum fly_local_status fly_local_input(struct fly_local_port *port,
    uint32_t tick, uint64_t actions);
enum fly_local_status fly_local_poll(struct fly_local_port *port,
    struct fly_local_event *out);
enum fly_local_status fly_local_leave(struct fly_local_port *port);
void fly_local_close(struct fly_local_port *port);

/* Adopt the owner's inherited, connected endpoint. On POSIX this is a Unix
 * SOCK_SEQPACKET descriptor. On Windows this is a Win32 HANDLE for the server
 * end of a synchronous duplex message pipe created with owner-only access
 * and PIPE_REJECT_REMOTE_CLIENTS. The owner connects and retains the other
 * endpoint before handing off the handle. Storage must stay put until close. */
bool fly_local_bind_socket(struct fly_local_port *port, fly_local_endpoint endpoint,
    enum fly_local_role role, uint32_t content);
enum fly_local_status fly_local_snapshot(struct fly_local_port *port,
    uint32_t tick, const uint8_t *packet, size_t len);
enum fly_local_status fly_local_finish(struct fly_local_port *port,
    uint32_t tick, const struct fly_local_score *score);

#endif

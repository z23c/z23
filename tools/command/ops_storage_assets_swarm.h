/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: shared Z23A seeder lifecycle, framing, sockets, and peer probes.
 */
#ifndef ZCL_OPS_STORAGE_ASSETS_SWARM_H
#define ZCL_OPS_STORAGE_ASSETS_SWARM_H

#include "base/result.h"
#include "platform/socket_compat.h"
#include <stdatomic.h>

enum {
    AV_SW_HEADER = 12,
    AV_SW_VERSION = 1,
    AV_SW_CHUNK = 262144,
    AV_SW_MAX_PAYLOAD = 16 * 1024 * 1024,
    AV_SW_TIMEOUT_MS = 5000,
    AV_SW_ENDPOINT_CAP = 256,
    AV_SW_PEERS = 16,
    AV_SW_CLIENTS = 64,
    AV_SW_PING = 1,
    AV_SW_CATALOG = 2,
    AV_SW_MANIFEST = 3,
    AV_SW_BLOB = 4,
    AV_SW_ERR = 0x80,
    AV_SW_REPLY = 0x80,
    AV_SW_BLOB_REQ = 44,
    AV_SW_BLOB_META = 9,
    AV_SW_PONG = 12,
    AV_SW_REQ_MAX = 64
};

enum { AV_SW_DEFAULT_PORT = 22330, AV_SW_DEFAULT_RELOAD_S = 15 };

struct av_sw_embedded_config {
    const char *vault;      /* NULL uses the asset vault default. */
    const char *bind;       /* NULL binds 0.0.0.0. */
    uint16_t port;          /* 0 selects an ephemeral port. */
    int64_t reload_s;       /* Nonpositive uses AV_SW_DEFAULT_RELOAD_S. */
    void (*heartbeat)(void); /* Optional notification after a poll cycle. */
};

struct av_sw_embedded_handle;
struct av_sw_embedded_info {
    const char *vault;      /* Valid until the handle is destroyed. */
    uint16_t port;
    uint32_t collections, blobs;
};

bool av_sw_embedded_vault_present(const char *vault);
/* Open synchronously. The configuration is consumed during the call. */
struct zcl_result av_sw_embedded_open(const struct av_sw_embedded_config *config,
                                      struct av_sw_embedded_handle **out,
                                      struct av_sw_embedded_info *info);
/* Run once on the caller's thread. Closes sockets and flushes telemetry
 * before returning. The stop flag must remain valid throughout the call. */
bool av_sw_embedded_run(struct av_sw_embedded_handle *handle,
                        const volatile _Atomic bool *stop_requested);
/* Also releases a listener opened but never run. Call after the loop exits. */
void av_sw_embedded_destroy(struct av_sw_embedded_handle *handle);

struct av_sw_endpoint {
    struct sockaddr_storage addr;
    size_t len;
};

struct av_sw_peer {
    char spec[AV_SW_ENDPOINT_CAP];
    struct av_sw_endpoint endpoint;
    int64_t rtt;
    uint32_t collections, blobs;
    unsigned active;
    bool healthy;
};

struct json_value;
struct zcl_command_reply;

bool av_sw_discover(struct zcl_command_reply *reply, const char *vault,
                    const struct json_value *input, struct av_sw_peer *peers,
                    size_t *count);
size_t av_sw_probe_peers(struct av_sw_peer *peers, size_t count);
bool av_sw_append_peer_rows(struct json_value *out, const struct av_sw_peer *peers,
                            size_t count, bool inventory);

enum av_sw_result { AV_SW_PENDING, AV_SW_DONE, AV_SW_FAILED };
enum av_sw_phase { AV_SW_CONNECT, AV_SW_SEND, AV_SW_READ_HEADER, AV_SW_READ_BODY };

struct av_sw_rpc {
    platform_socket_t fd;
    enum av_sw_phase phase;
    uint8_t request[AV_SW_HEADER + AV_SW_REQ_MAX];
    uint8_t header[AV_SW_HEADER];
    uint8_t *body;
    size_t len, pos, capacity;
    int64_t started;
    uint8_t expected;
};

bool av_swarm_ping_peer(const char *host_port, uint32_t *rtt_ms_out,
                        uint32_t *collections_out, uint32_t *blobs_out);

int64_t av_sw_now_ms(void);
void av_sw_header_write(uint8_t *header, uint8_t op, uint32_t len);
bool av_sw_header_read(const uint8_t *header, uint8_t *op, uint32_t *len);
bool av_sw_split_endpoint(const char *spec, size_t len, char host[256],
                          uint16_t *port);
bool av_sw_valid_endpoint(const char *spec);
bool av_sw_resolve(const char *host, uint16_t port, struct av_sw_endpoint *ep);
platform_socket_t av_sw_listen(const char *host, uint16_t *port);
enum av_sw_result av_sw_recv(platform_socket_t fd, uint8_t *buf, size_t len,
                            size_t *pos);
enum av_sw_result av_sw_send(platform_socket_t fd, uint8_t *buf, size_t len,
                            size_t *pos);
void av_sw_close(platform_socket_t *fd);
int av_sw_poll(platform_socket_pollfd *fds, size_t count, int ms);
void av_sw_rpc_start(struct av_sw_rpc *rpc, const struct av_sw_endpoint *ep,
                     uint8_t op, const void *payload, size_t len,
                     uint8_t *body, size_t capacity);
short av_sw_rpc_events(const struct av_sw_rpc *rpc);
enum av_sw_result av_sw_rpc_step(struct av_sw_rpc *rpc, short events,
                                 int64_t now);
bool av_sw_rpc_wait(struct av_sw_rpc *rpc);
bool av_sw_pong(const struct av_sw_rpc *rpc, uint32_t *collections,
                uint32_t *blobs);

#endif

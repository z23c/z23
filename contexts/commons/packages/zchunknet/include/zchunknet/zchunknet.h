/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCHUNKNET_H
#define ZCHUNKNET_H

#include <stddef.h>
#include <stdint.h>

enum zcn_mode { ZCN_MODE_PRIVATE = 0, ZCN_MODE_PUBLIC_GAMING = 1 };
enum zcn_transport { ZCN_NONE, ZCN_LAN_NOISE, ZCN_PUBLIC_NOISE, ZCN_TOR_ONION };

typedef struct {
    uint64_t peer_id;
    bool is_lan_trusted, has_noise_xxhfs, has_tor_onion;
    uint32_t rtt_ms, bandwidth_kbps;
} zcn_peer;

typedef struct {
    enum zcn_mode mode;
} zcn_request;

typedef struct {
    enum zcn_transport transport;
    zcn_peer peer;
} zcn_route;

typedef struct {
    uint64_t first_byte_ms, total_ms;
    uint32_t overhead_percent;
} zcn_estimate;

enum zcn_type {
    ZCN_HAVE = 1, ZCN_GET_CHUNK, ZCN_CHUNK_DATA, ZCN_PARITY_DATA, ZCN_USK_HEAD
};
enum {
    ZCN_VERSION = 1, ZCN_HEADER = 128, ZCN_CONTROL = 512,
    ZCN_SMALL = 4224, ZCN_BULK = 65664
};

typedef struct {
    enum zcn_type type;
    uint8_t locator[32];
    const uint8_t *payload;
    size_t payload_len;
} zcn_frame;

/* Use distinct valid input/output storage. Failure clears supplied outputs. */
bool zcn_select_route(const zcn_request *request, const zcn_peer *peers,
                      size_t count, zcn_route *out);
bool zcn_estimate_transfer(const zcn_route *route, uint32_t bytes, zcn_estimate *out);
size_t zcn_frame_size(enum zcn_type type, size_t payload_len);
/* len must equal the canonical size. Decoded payload borrows wire storage. */
bool zcn_frame_encode(const zcn_frame *frame, uint8_t *wire, size_t len);
bool zcn_frame_decode(const uint8_t *wire, size_t len, zcn_frame *out);

#endif

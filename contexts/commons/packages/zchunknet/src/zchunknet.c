/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zchunknet/zchunknet.h"

#include <string.h>

static enum zcn_transport transport_for(enum zcn_mode mode, const zcn_peer *peer)
{
    if (peer->has_noise_xxhfs) {
        if (peer->is_lan_trusted) return ZCN_LAN_NOISE;
        if (mode == ZCN_MODE_PUBLIC_GAMING) return ZCN_PUBLIC_NOISE;
    }
    return peer->has_tor_onion ? ZCN_TOR_ONION : ZCN_NONE;
}

static bool preferred(const zcn_route *a, const zcn_route *b)
{
    if (b->transport == ZCN_NONE) return true;
    if ((a->transport == ZCN_TOR_ONION) != (b->transport == ZCN_TOR_ONION))
        return b->transport == ZCN_TOR_ONION;
    if (a->peer.rtt_ms != b->peer.rtt_ms)
        return a->peer.rtt_ms < b->peer.rtt_ms;
    if (a->peer.bandwidth_kbps != b->peer.bandwidth_kbps)
        return a->peer.bandwidth_kbps > b->peer.bandwidth_kbps;
    return a->peer.peer_id < b->peer.peer_id;
}

bool zcn_select_route(const zcn_request *request, const zcn_peer *peers,
                      size_t count, zcn_route *out)
{
    if (!out) return false;
    *out = (zcn_route){0};
    if (!request || !peers || count > SIZE_MAX / sizeof(*peers)) return false;
    if (request->mode != ZCN_MODE_PRIVATE && request->mode != ZCN_MODE_PUBLIC_GAMING)
        return false;
    for (size_t i = 0; i < count; ++i) {
        zcn_route candidate = {transport_for(request->mode, &peers[i]), peers[i]};
        if (candidate.transport != ZCN_NONE && preferred(&candidate, out))
            *out = candidate;
    }
    return out->transport != ZCN_NONE;
}

bool zcn_estimate_transfer(const zcn_route *route, uint32_t bytes, zcn_estimate *out)
{
    if (!out) return false;
    *out = (zcn_estimate){0};
    if (!route || !route->peer.bandwidth_kbps) return false;
    const zcn_peer *peer = &route->peer;
    bool onion = route->transport == ZCN_TOR_ONION;
    if (onion) {
        if (!peer->has_tor_onion) return false;
    } else if (!peer->has_noise_xxhfs ||
               route->transport != (peer->is_lan_trusted ? ZCN_LAN_NOISE : ZCN_PUBLIC_NOISE)) {
        return false;
    }
    out->overhead_percent = onion ? 20 : 3;
    out->first_byte_ms = (uint64_t)peer->rtt_ms * (onion ? 3 : 1);
    uint64_t scaled_bits = (uint64_t)bytes * 8 * (100 + out->overhead_percent);
    uint64_t rate = (uint64_t)peer->bandwidth_kbps * 100;
    out->total_ms = out->first_byte_ms + (scaled_bits + rate - 1) / rate;
    return true;
}

size_t zcn_frame_size(enum zcn_type type, size_t payload_len)
{
    switch (type) {
    case ZCN_HAVE:
    case ZCN_GET_CHUNK:
    case ZCN_USK_HEAD:
        return payload_len <= ZCN_CONTROL - ZCN_HEADER ? ZCN_CONTROL : 0;
    case ZCN_CHUNK_DATA:
    case ZCN_PARITY_DATA:
        if (!payload_len || payload_len > ZCN_BULK - ZCN_HEADER) return 0;
        return payload_len <= ZCN_SMALL - ZCN_HEADER ? ZCN_SMALL : ZCN_BULK;
    default:
        return 0;
    }
}

bool zcn_frame_encode(const zcn_frame *frame, uint8_t *wire, size_t len)
{
    if (!wire) return false;
    memset(wire, 0, len);
    if (!frame || !len || len != zcn_frame_size(frame->type, frame->payload_len))
        return false;
    if (frame->payload_len && !frame->payload) return false;
    memcpy(wire, "ZCHN", 4);
    wire[4] = ZCN_VERSION;
    wire[5] = (uint8_t)frame->type;
    for (unsigned i = 0; i < 4; ++i)
        wire[8 + i] = (uint8_t)((uint32_t)frame->payload_len >> (8 * i));
    memcpy(wire + 12, frame->locator, sizeof(frame->locator));
    if (frame->payload_len)
        memcpy(wire + ZCN_HEADER, frame->payload, frame->payload_len);
    return true;
}

static bool all_zero(const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        if (bytes[i]) return false;
    return true;
}

bool zcn_frame_decode(const uint8_t *wire, size_t len, zcn_frame *out)
{
    if (!out) return false;
    *out = (zcn_frame){0};
    if (!wire || (len != ZCN_CONTROL && len != ZCN_SMALL && len != ZCN_BULK))
        return false;
    if (memcmp(wire, "ZCHN", 4) || wire[4] != ZCN_VERSION ||
        !all_zero(wire + 6, 2) || !all_zero(wire + 44, ZCN_HEADER - 44))
        return false;
    uint32_t n = 0;
    for (unsigned i = 0; i < 4; ++i)
        n |= (uint32_t)wire[8 + i] << (8 * i);
    enum zcn_type type = (enum zcn_type)wire[5];
    if (len != zcn_frame_size(type, n)) return false;
    if (!all_zero(wire + ZCN_HEADER + n, len - ZCN_HEADER - n)) return false;
    out->type = type;
    memcpy(out->locator, wire + 12, sizeof(out->locator));
    out->payload_len = n;
    out->payload = n ? wire + ZCN_HEADER : NULL;
    return true;
}

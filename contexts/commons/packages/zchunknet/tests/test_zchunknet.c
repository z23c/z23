/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zchunknet/zchunknet.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void absorb(uint8_t byte)
{
    digest = (digest ^ byte) * UINT64_C(1099511628211);
}

static void routes(void)
{
    const zcn_peer peers[] = {
        {1, false, false, false, 0, 1000000},
        {2, false, true, false, 1, 1000000},
        {3, false, true, true, 2, 1000},
        {4, true, true, true, 3, 1000}
    };
    zcn_request req = {0};
    zcn_route r;
    zcn_estimate e;
    assert(req.mode == ZCN_MODE_PRIVATE);
    assert(zcn_select_route(&req, peers, 4, &r));
    assert(r.transport == ZCN_LAN_NOISE && r.peer.peer_id == 4);
    absorb(r.transport);
    assert(zcn_estimate_transfer(&r, 1000, &e));
    assert(e.first_byte_ms == 3 && e.total_ms == 12 && e.overhead_percent == 3);
    assert(zcn_select_route(&req, peers, 3, &r));
    assert(r.transport == ZCN_TOR_ONION && r.peer.peer_id == 3);
    absorb(r.transport);
    assert(zcn_estimate_transfer(&r, 1000, &e));
    assert(e.first_byte_ms == 6 && e.total_ms == 16 && e.overhead_percent == 20);
    assert(!zcn_select_route(&req, peers, 2, &r));
    assert(!r.transport && !r.peer.peer_id);
    req.mode = ZCN_MODE_PUBLIC_GAMING;
    assert(zcn_select_route(&req, peers, 4, &r));
    assert(r.transport == ZCN_PUBLIC_NOISE && r.peer.peer_id == 2);
    absorb(r.transport);
    assert(zcn_estimate_transfer(&r, 1000, &e));
    assert(e.first_byte_ms == 1 && e.total_ms == 2 && e.overhead_percent == 3);
    assert(!zcn_select_route(&req, peers, 1, &r));
}

static void boundaries(void)
{
    zcn_request req = {0};
    zcn_peer peers[] = {
        {1, true, false, true, 1, 1},
        {3, false, false, true, 1, 2},
        {2, false, false, true, 1, 2}
    };
    zcn_route r;
    zcn_estimate e;
    assert(zcn_select_route(&req, peers, 3, &r));
    assert(r.transport == ZCN_TOR_ONION && r.peer.peer_id == 2);
    r.peer.rtt_ms = UINT32_MAX;
    r.peer.bandwidth_kbps = 1;
    assert(zcn_estimate_transfer(&r, UINT32_MAX, &e));
    assert(e.total_ms == UINT64_C(54116587917));
    r.peer.bandwidth_kbps = 0;
    assert(!zcn_estimate_transfer(&r, 1, &e));
    assert(!e.first_byte_ms && !e.total_ms && !e.overhead_percent);
    assert(!zcn_estimate_transfer(NULL, 1, &e));
    assert(!zcn_estimate_transfer(&r, 1, NULL));
    assert(!zcn_select_route(&req, peers, 0, &r));
    assert(!zcn_select_route(NULL, peers, 1, &r));
    assert(!zcn_select_route(&req, NULL, 1, &r));
    assert(!zcn_select_route(&req, peers, 1, NULL));
    req.mode = (enum zcn_mode)2;
    assert(!zcn_select_route(&req, peers, 3, &r));
}

static uint8_t wire[ZCN_BULK + 1], data[65536];

static void reject(size_t len)
{
    zcn_frame out = {.type = ZCN_HAVE, .locator = {1}, .payload = data, .payload_len = 1};
    assert(!zcn_frame_decode(wire, len, &out));
    assert(!out.type && !out.locator[0] && !out.payload && !out.payload_len);
}

static void round_trip(enum zcn_type type, size_t n, size_t len)
{
    zcn_frame in = {type, {1, [31] = 255}, data, n}, out;
    memset(wire, 0xff, sizeof(wire));
    assert(zcn_frame_size(type, n) == len);
    assert(zcn_frame_encode(&in, wire, len));
    assert(!memcmp(wire, "ZCHN\1", 5) && wire[5] == type);
    assert(wire[8] == (uint8_t)n && wire[9] == (uint8_t)(n >> 8));
    assert(wire[10] == (uint8_t)(n >> 16) && !wire[11]);
    assert(!memcmp(wire + 12, in.locator, 32));
    assert(zcn_frame_decode(wire, len, &out));
    assert(out.type == type && out.payload_len == n);
    assert(!memcmp(in.locator, out.locator, 32));
    if (n) assert(!memcmp(data, out.payload, n));
    for (size_t i = 0; i < len; ++i) absorb(wire[i]);
    reject(len - 1);
    reject(len + 1);
    const size_t offsets[] = {0, 4, 5, 6, 11, 44, 127};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        wire[offsets[i]] ^= 255;
        reject(len);
        wire[offsets[i]] ^= 255;
    }
    if (ZCN_HEADER + n < len) {
        wire[len - 1] = 1;
        reject(len);
    }
}

static void malformed(void)
{
    zcn_frame f = {.type = ZCN_HAVE};
    assert(!zcn_frame_encode(NULL, wire, ZCN_CONTROL));
    assert(!zcn_frame_encode(&f, NULL, ZCN_CONTROL));
    assert(!zcn_frame_decode(NULL, ZCN_CONTROL, &f));
    assert(!zcn_frame_decode(wire, ZCN_CONTROL, NULL));
    f = (zcn_frame){.type = ZCN_CHUNK_DATA, .payload_len = 1};
    assert(!zcn_frame_encode(&f, wire, ZCN_SMALL));
    for (size_t i = 0; i < ZCN_SMALL; ++i) assert(!wire[i]);
    f.payload = data;
    assert(!zcn_frame_encode(&f, wire, ZCN_SMALL - 1));
    assert(!zcn_frame_encode(&f, wire, ZCN_BULK));
    assert(zcn_frame_encode(&f, wire, ZCN_SMALL));
    reject(ZCN_BULK);
    assert(!zcn_frame_size(ZCN_HAVE, 385));
    assert(!zcn_frame_size(ZCN_PARITY_DATA, 0));
    assert(!zcn_frame_size(ZCN_CHUNK_DATA, 65537));
    assert(!zcn_frame_size(ZCN_CHUNK_DATA, SIZE_MAX));
}

int main(void)
{
    routes();
    boundaries();
    for (size_t i = 0; i < sizeof(data); ++i) data[i] = (uint8_t)(i * 31 + 7);
    round_trip(ZCN_HAVE, 0, 512);
    round_trip(ZCN_GET_CHUNK, 32, 512);
    round_trip(ZCN_USK_HEAD, 384, 512);
    round_trip(ZCN_CHUNK_DATA, 1, 4224);
    round_trip(ZCN_PARITY_DATA, 4096, 4224);
    round_trip(ZCN_CHUNK_DATA, 4097, 65664);
    round_trip(ZCN_PARITY_DATA, 65536, 65664);
    malformed();
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}

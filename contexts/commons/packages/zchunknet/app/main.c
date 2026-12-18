/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zchunknet/zchunknet.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const zcn_peer peers[] = {
        {1, false, true, true, 8, 100000},
        {2, true, true, false, 2, 1000000},
        {3, false, true, false, 1, 1000000}
    };
    zcn_request request = {0};
    zcn_route route;
    zcn_estimate estimate;
    zcn_frame get = {.type = ZCN_GET_CHUNK, .locator = {42}}, decoded;
    uint8_t wire[ZCN_CONTROL];
    if (!zcn_frame_encode(&get, wire, sizeof(wire)) ||
        !zcn_frame_decode(wire, sizeof(wire), &decoded) ||
        decoded.type != get.type || memcmp(get.locator, decoded.locator, 32))
        return 1;

    const enum zcn_transport expected[] = {ZCN_LAN_NOISE, ZCN_TOR_ONION, ZCN_PUBLIC_NOISE};
    const char *labels[] = {"LAN Noise", "Tor onion", "Gaming Noise"};
    for (unsigned i = 0; i < 3; ++i) {
        if (i == 2) request.mode = ZCN_MODE_PUBLIC_GAMING;
        if (!zcn_select_route(&request, peers, i == 1 ? 1 : 3, &route) ||
            route.transport != expected[i] ||
            !zcn_estimate_transfer(&route, ZCN_BULK, &estimate))
            return 1;
        printf("%s peer %" PRIu64 " first %" PRIu64 " ms total %" PRIu64
               " ms overhead %" PRIu32 "%%\n", labels[i], route.peer.peer_id,
               estimate.first_byte_ms, estimate.total_ms, estimate.overhead_percent);
    }
    return 0;
}

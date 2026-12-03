/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: bounded read-only landing status over an authenticated SSH peer. */
#ifndef ZCL_NATIVE_DEV_FLEET_LANDING_PEER_H
#define ZCL_NATIVE_DEV_FLEET_LANDING_PEER_H
#include <stdint.h>
#include <stddef.h>
struct json_value;

enum zcl_fleet_landing_peer_result {
    ZCL_FLEET_LANDING_PEER_OK = 0,
    ZCL_FLEET_LANDING_PEER_BAD_INPUT,
    ZCL_FLEET_LANDING_PEER_REFUSED,
    ZCL_FLEET_LANDING_PEER_TRANSPORT,
    ZCL_FLEET_LANDING_PEER_BAD_REPLY,
    ZCL_FLEET_LANDING_PEER_NO_MEMORY
};

/* out must be initialized; it receives only the validated bounded observation or typed refusal.
 * Strings are control-free; omitted fields mean unknown. Empty peer_binary
 * selects literal z23-dev; an override must be a safe absolute z23-dev path. */
enum zcl_fleet_landing_peer_result zcl_fleet_landing_peer_read(
    const char *peer, const char *peer_binary, int64_t seq, struct json_value *out);
#if defined(ZCL_TESTING)
struct zcl_spawn_binary_observation;
typedef int (*zcl_fleet_landing_peer_test_transport)(const char *const argv[], void *out,
    size_t cap, int timeout_ms, struct zcl_spawn_binary_observation *observation);
void zcl_fleet_landing_peer_set_test_transport(zcl_fleet_landing_peer_test_transport fn);
#endif
#endif

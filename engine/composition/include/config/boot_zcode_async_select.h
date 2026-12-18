/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Select an independent ZCODE work peer for async proof. */

#ifndef ZCL_CONFIG_BOOT_ZCODE_ASYNC_SELECT_H
#define ZCL_CONFIG_BOOT_ZCODE_ASYNC_SELECT_H

#include <stdbool.h>
#include <stdint.h>

struct db_build_job;
struct db_build_proof_event;
struct vcs_zcode_work_capability_v1;
struct vcs_zcode_work_node;

/* Observed network-physics and transport-encryption telemetry for one peer. */
struct boot_zcode_peer_physics {
    bool known;             /* true when live transport telemetry was observed */
    bool noise_established; /* hybrid post-quantum Noise XXhfs established */
    bool via_tor;           /* .onion or loopback Tor hidden-service ingress */
    int64_t rtt_us;         /* measured average RTT in microseconds (<=0 unknown) */
};

typedef bool (*boot_zcode_peer_physics_fn)(
    uint64_t peer_id, void *ctx, struct boot_zcode_peer_physics *out);

/* True when the event names a work session that is no longer live. Session
 * ids never return, so nothing can answer the request there any more. */
bool boot_zcode_async_session_lost(
    struct vcs_zcode_work_node *work,
    const struct db_build_proof_event *event);
/* True when the request can no longer be answered where it was sent: its
 * lease is over or its session is gone. */
bool boot_zcode_async_needs_retry(
    struct vcs_zcode_work_node *work,
    const struct db_build_proof_event *event, int64_t now);
/* Legacy capability-only selector (offline unit tests without live transport
 * telemetry). Production dispatch MUST use boot_zcode_async_select_peer_scored. */
bool boot_zcode_async_select_peer(
    struct vcs_zcode_work_node *work,
    const struct db_build_proof_event *event,
    const struct db_build_job *job, uint8_t work_kind, int64_t now,
    uint64_t *peer_out, struct vcs_zcode_work_capability_v1 *capability_out);
/* Fail-closed, physics-aware, load-balanced worker selection: requires live
 * physics_fn proving known=true and noise_established=true (refuses NULL
 * callback, probe failure, unknown telemetry, and plaintext peers), prefers
 * direct Noise/TCP over Tor, lower 10 ms RTT bucket, higher bounded free queue
 * headroom and slots, and breaks ties with deterministic SHA3-256 rendezvous
 * (HRW) hashing over (action_id, peer_id). Clears outputs on every failure. */
bool boot_zcode_async_select_peer_scored(
    struct vcs_zcode_work_node *work,
    const struct db_build_proof_event *event,
    const struct db_build_job *job, uint8_t work_kind, int64_t now,
    boot_zcode_peer_physics_fn physics_fn, void *physics_ctx,
    uint64_t *peer_out, struct vcs_zcode_work_capability_v1 *capability_out);
/* Returns the next_action it logged: `z23 join` when no capable worker
 * exists, otherwise the toolchain compare. Never a flag recitation. */
const char *boot_zcode_async_log_no_peer(
    struct vcs_zcode_work_node *work, const struct db_build_job *job,
    const char *action_id, int64_t now);

#endif /* ZCL_CONFIG_BOOT_ZCODE_ASYNC_SELECT_H */

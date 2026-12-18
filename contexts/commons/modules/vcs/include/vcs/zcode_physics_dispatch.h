/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Physics-aware P2P C23 factory scheduler, signed worker telemetry
 *          beacons, Straus batch verification, and bounded straggler hedging. */

#ifndef ZCL_VCS_ZCODE_PHYSICS_DISPATCH_H
#define ZCL_VCS_ZCODE_PHYSICS_DISPATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_WORKER_BEACON_VERSION 1u
#define VCS_ZCODE_WORKER_BEACON_BODY_BYTES 148u
#define VCS_ZCODE_WORKER_BEACON_WIRE_BYTES 212u
#define VCS_ZCODE_PHYSICS_MAX_BATCH 64u
#define VCS_ZCODE_PHYSICS_MIN_RAM_HEADROOM_MIB 1024u
#define VCS_ZCODE_PHYSICS_MAX_THERMAL_PCT 80u
#define VCS_ZCODE_PHYSICS_QUARANTINE_STRIKES 3u

enum vcs_zcode_physics_transport_flag {
    /* Fail-closed gate: every dispatched worker MUST run Noise XXhfs
     * (X25519 + ML-KEM-768); plaintext peers are unconditionally refused. */
    VCS_ZCODE_PHYS_NOISE_XXHFS = 1u << 0,
    /* Direct intra-fleet Noise/TCP without Tor circuit latency/jitter. */
    VCS_ZCODE_PHYS_DIRECT_NO_TOR = 1u << 1,
    VCS_ZCODE_PHYS_TRANSPORT_MASK = 0x03u,
};

enum vcs_zcode_physics_refusal {
    VCS_ZCODE_PHYS_OK = 0,
    VCS_ZCODE_PHYS_BAD_INPUT,
    VCS_ZCODE_PHYS_NO_ENCRYPTED_WORKER,
    VCS_ZCODE_PHYS_CAPACITY_EXHAUSTED,
    VCS_ZCODE_PHYS_HEDGE_NOT_DUE,
    VCS_ZCODE_PHYS_HEDGE_BUDGET_FULL,
    VCS_ZCODE_PHYS_NO_SECONDARY_WORKER,
};

/* Signed capacity + network-physics + warm-cache telemetry beacon
 * (zcl.zcode.worker_telemetry.v1). */
struct vcs_zcode_worker_beacon_v1 {
    uint16_t version;
    uint8_t transport_flags;
    uint8_t thermal_throttle_pct;
    uint8_t worker_ed25519_pub[32];
    uint8_t noise_peer_fp[32];
    uint8_t epoch_cache_root[32];
    int64_t observed_unix;
    int64_t expires_unix;
    uint16_t total_cpu_cores;
    uint16_t free_cpu_cores;
    uint16_t in_flight_jobs;
    uint16_t reserved_p0_cores;
    uint32_t avail_ram_mib;
    uint32_t rtt_us;
    uint32_t bandwidth_kbps;
    uint32_t p50_tu_us;
    uint32_t p95_tu_us;
    uint8_t signature[64];
};

/* Portable cryptographic fraud witness proving one worker signed two distinct
 * telemetry beacons for the same observation timestamp. */
struct vcs_zcode_beacon_equivocation_v1 {
    uint8_t worker_ed25519_pub[32];
    int64_t observed_unix;
    uint8_t wire_a[VCS_ZCODE_WORKER_BEACON_WIRE_BYTES];
    uint8_t wire_b[VCS_ZCODE_WORKER_BEACON_WIRE_BYTES];
};

/* Local per-worker observation tracked alongside a verified signed beacon. */
struct vcs_zcode_physics_worker_state {
    struct vcs_zcode_worker_beacon_v1 beacon;
    uint32_t stall_strikes;
    bool equivocated;
};

/* Immutable job physics profile for scheduling and straggler hedging. */
struct vcs_zcode_physics_job {
    uint8_t action_root[32];
    uint8_t epoch_cache_root[32];
    uint64_t transfer_bytes;
    uint64_t est_cpu_us;
    uint32_t required_ram_mib;
    uint32_t critical_path_slack_us;
    uint64_t remaining_deadline_us;
};

struct vcs_zcode_physics_decision {
    size_t worker_index;
    uint64_t predicted_completion_us;
    uint64_t transfer_us;
    uint64_t queue_wait_us;
    uint64_t exec_us;
    bool warm_cache_hit;
    bool direct_noise_no_tor;
};

enum vcs_zcode_gpu_backend_bits {
    VCS_ZCODE_GPU_NONE = 0,
    VCS_ZCODE_GPU_VULKAN = 1u << 0,
    VCS_ZCODE_GPU_METAL = 1u << 1,
    VCS_ZCODE_GPU_D3D12 = 1u << 2,
    VCS_ZCODE_GPU_GLES = 1u << 3,
    VCS_ZCODE_GPU_CPU_FALLBACK = 1u << 4,
};

/* gpu_hardware_qualified is set only after live compute qualification. */
struct vcs_zcode_gpu_worker_profile {
    struct vcs_zcode_physics_worker_state base;
    uint32_t gpu_backend_mask;
    bool gpu_hardware_qualified;
    bool is_local_host;
    uint64_t avail_vram_bytes;
    uint32_t gpu_gflops_fp32;
    uint32_t pcie_bandwidth_mbps;
    uint8_t gpu_thermal_pct;
    uint16_t gpu_in_flight_jobs;
};

struct vcs_zcode_gpu_job_profile {
    uint64_t input_bytes;
    uint64_t output_bytes;
    uint64_t required_vram_bytes;
    uint64_t work_mflops;
    uint64_t est_cpu_us;
    /* Host RAM the CPU fallback must leave free, above the P0 headroom. */
    uint32_t required_ram_mib;
    uint32_t required_backend_mask;
    bool allow_cpu_fallback;
};

struct vcs_zcode_gpu_decision {
    size_t worker_index;
    bool selected_gpu;
    uint64_t predicted_total_us;
    uint64_t net_transfer_us;
    uint64_t pcie_transfer_us;
    uint64_t compute_us;
    uint64_t queue_wait_us;
};

/* Select the fastest qualified GPU or permitted CPU fallback with saturating
 * integer arithmetic. Remote workers require a fresh, cryptographically valid
 * Noise XXhfs beacon; local GPU workers require neither network transport nor
 * a beacon. CPU fallback, including on the local host, is admitted only by
 * the same core, RAM, and thermal checks as vcs_zcode_physics_estimate_worker.
 * On refusal *out is left untouched. Equal totals retain the lowest worker
 * index, and CPU wins an equal-cost tie against GPU on the same worker. */
enum vcs_zcode_physics_refusal vcs_zcode_physics_select_gpu_worker(
    const struct vcs_zcode_gpu_worker_profile *workers, size_t worker_count,
    const struct vcs_zcode_gpu_job_profile *job, int64_t now_unix,
    struct vcs_zcode_gpu_decision *out);

/* Integer fixed-point EWMA + MAD estimator for deterministic cross-platform
 * p50/p95 latency tracking (zero floating-point). */
struct vcs_zcode_physics_ewma {
    uint32_t p50_us;
    uint32_t mad_us;
    uint32_t samples;
};

/* Canonical serialize / parse / sign / verify for worker telemetry beacons. */
bool vcs_zcode_worker_beacon_seal(struct vcs_zcode_worker_beacon_v1 *beacon,
                                  const uint8_t secret[32],
                                  const uint8_t pubkey[32],
                                  uint8_t wire_out[VCS_ZCODE_WORKER_BEACON_WIRE_BYTES]);
bool vcs_zcode_worker_beacon_parse(const uint8_t *wire, size_t wire_len,
                                   struct vcs_zcode_worker_beacon_v1 *out);
bool vcs_zcode_worker_beacon_verify(const struct vcs_zcode_worker_beacon_v1 *beacon,
                                    int64_t now_unix);

/* Verify a batch of up to VCS_ZCODE_PHYSICS_MAX_BATCH signed beacons in one
 * randomized Straus multi-scalar multiplication (ed25519_verify_batch).
 * Returns true IFF every beacon in [0..count) is structurally valid, fresh at
 * now_unix, and cryptographically signed by its worker_ed25519_pub. */
bool vcs_zcode_worker_beacon_verify_batch(
    const struct vcs_zcode_worker_beacon_v1 *beacons, size_t count,
    int64_t now_unix);

/* Detect and verify signed telemetry equivocation (two distinct valid beacons
 * from the same worker pubkey at the exact same observed_unix). */
bool vcs_zcode_beacon_equivocation_build(
    const uint8_t wire_a[VCS_ZCODE_WORKER_BEACON_WIRE_BYTES],
    const uint8_t wire_b[VCS_ZCODE_WORKER_BEACON_WIRE_BYTES],
    struct vcs_zcode_beacon_equivocation_v1 *out);
bool vcs_zcode_beacon_equivocation_verify(
    const struct vcs_zcode_beacon_equivocation_v1 *witness);

/* Deterministic integer physics cost estimator (RTT + BDP transfer +
 * Little's Law queueing + thermal-scaled CPU + warm-cache discount +
 * Tor jitter penalty + Byzantine stall penalty). Returns false if the worker
 * is ineligible (plaintext, expired, P0-starved, throttled, or quarantined). */
bool vcs_zcode_physics_estimate_worker(
    const struct vcs_zcode_physics_worker_state *worker,
    const struct vcs_zcode_physics_job *job,
    int64_t now_unix,
    struct vcs_zcode_physics_decision *out);

/* Select the optimal encrypted Noise XXhfs worker for `job` using the physics
 * cost model with deterministic SHA3-256 HRW tie-breaking over
 * (action_root, worker_ed25519_pub). Optional `exclude_worker_pub` skips one
 * worker (used for hedged secondary dispatch). */
enum vcs_zcode_physics_refusal vcs_zcode_physics_select_worker(
    const struct vcs_zcode_physics_worker_state *workers, size_t worker_count,
    const struct vcs_zcode_physics_job *job, int64_t now_unix,
    const uint8_t *exclude_worker_pub,
    struct vcs_zcode_physics_decision *out);

/* Decide whether an in-flight job on `primary` should launch a bounded
 * speculative hedge onto a distinct encrypted Noise XXhfs secondary worker. */
enum vcs_zcode_physics_refusal vcs_zcode_physics_plan_hedge(
    const struct vcs_zcode_physics_worker_state *workers, size_t worker_count,
    size_t primary_index, const struct vcs_zcode_physics_job *job,
    int64_t now_unix, uint64_t elapsed_us,
    uint32_t active_hedges, uint32_t max_hedges,
    struct vcs_zcode_physics_decision *secondary_out);

/* Integer EWMA + MAD latency updater (alpha = 1/8) and p95 bound estimator. */
void vcs_zcode_physics_ewma_update(struct vcs_zcode_physics_ewma *ewma,
                                   uint32_t sample_us);
uint32_t vcs_zcode_physics_ewma_p95_us(const struct vcs_zcode_physics_ewma *ewma);

#endif /* ZCL_VCS_ZCODE_PHYSICS_DISPATCH_H */

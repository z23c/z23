/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Persistent Merkle world/plugin hot-swap DAG, ABI-hash-locked
 *          stateless plugin slots, epoch RCU swap/rollback, and latency receipts. */

#ifndef ZCL_VCS_ZCODE_HOTSWAP_GRAPH_H
#define ZCL_VCS_ZCODE_HOTSWAP_GRAPH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_HOTSWAP_VERSION 1u
#define VCS_ZCODE_HOTSWAP_MAX_SLOTS 32u
#define VCS_ZCODE_HOTSWAP_MAX_QUARANTINE 32u
#define VCS_ZCODE_HOTSWAP_MAX_BATCH 64u
#define VCS_ZCODE_HOTSWAP_SLOT_ID_MAX 64u
#define VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE 384u

/* Strict plugin capability lattice: zero network, filesystem, process, or
 * wallet/custody bits exist in the plugin capability domain. */
enum vcs_zcode_plugin_cap {
    VCS_ZCODE_PCAP_ECS_READ     = 1u << 0,
    VCS_ZCODE_PCAP_ECS_WRITE    = 1u << 1,
    VCS_ZCODE_PCAP_GPU_SHADER   = 1u << 2,
    VCS_ZCODE_PCAP_AUDIO_DSP    = 1u << 3,
    VCS_ZCODE_PCAP_ASSET_STREAM = 1u << 4,
    VCS_ZCODE_PCAP_INPUT_READ   = 1u << 5,
    VCS_ZCODE_PCAP_V1_MASK      = 0x3fu,
};

enum vcs_zcode_hotswap_result {
    VCS_ZCODE_HS_OK = 0,
    VCS_ZCODE_HS_BAD_INPUT,
    VCS_ZCODE_HS_BAD_WIRE,
    VCS_ZCODE_HS_BAD_SIGNATURE,
    VCS_ZCODE_HS_EXPIRED,
    VCS_ZCODE_HS_UNAUTHORIZED,
    VCS_ZCODE_HS_UNKNOWN_SLOT,
    VCS_ZCODE_HS_ABI_MISMATCH,
    VCS_ZCODE_HS_SCHEMA_MISMATCH,
    VCS_ZCODE_HS_CAPABILITY_DENIED,
    VCS_ZCODE_HS_SHADOW_REQUIRED,
    VCS_ZCODE_HS_BUDGET_EXCEEDED,
    VCS_ZCODE_HS_QUARANTINED,
    VCS_ZCODE_HS_NOTHING_STAGED,
    VCS_ZCODE_HS_NO_ROLLBACK,
    VCS_ZCODE_HS_ROLLED_BACK,
};

/* Signed stateless C23 plugin module descriptor (zcl.zcode.hotswap.module.v1). */
struct vcs_zcode_plugin_module_v1 {
    uint16_t version;
    uint32_t required_caps;
    uint32_t shadow_replay_frames;
    uint32_t max_observed_frame_us;
    uint8_t abi_root[32];
    uint8_t code_root[32];
    uint8_t state_schema_root[32];
    uint8_t toolchain_root[32];
    uint8_t author_pubkey[32];
    int64_t created_unix;
    int64_t expires_unix;
    char slot_id[VCS_ZCODE_HOTSWAP_SLOT_ID_MAX];
    uint8_t signature[64];
};

/* Host-defined immutable slot contract inside a 3D world / modular C23 app. */
struct vcs_zcode_hotswap_slot_spec {
    char slot_id[VCS_ZCODE_HOTSWAP_SLOT_ID_MAX];
    uint8_t abi_root[32];
    uint8_t initial_code_root[32];
    uint32_t allowed_caps;
    uint32_t max_frame_us;
};

/* Local admission & latency-budget policy enforced before any hot-swap. */
struct vcs_zcode_hotswap_policy {
    uint32_t min_shadow_frames;
    uint32_t max_commit_us;
    bool require_allowlist;
    const uint8_t (*allowed_authors)[32];
    size_t allowed_author_count;
};

/* Measured end-to-end latency receipt emitted at frame-boundary commit. */
struct vcs_zcode_hotswap_receipt_v1 {
    char slot_id[VCS_ZCODE_HOTSWAP_SLOT_ID_MAX];
    uint64_t epoch;
    uint8_t prev_world_root[32];
    uint8_t new_world_root[32];
    uint8_t prev_code_root[32];
    uint8_t new_code_root[32];
    uint32_t fetch_us;
    uint32_t compile_us;
    uint32_t verify_us;
    uint32_t shadow_us;
    uint32_t commit_us;
    bool commit_budget_exceeded;
};

struct vcs_zcode_hotswap_slot_state {
    struct vcs_zcode_hotswap_slot_spec spec;
    uint8_t active_code_root[32];
    uint8_t rollback_code_root[32];
    uint8_t staged_code_root[32];
    uint64_t active_epoch;
    bool has_rollback;
    bool has_staged;
};

/* Host-observed shadow-world replay evidence for one candidate module.
 * Never trust self-attested author frame counts/timings: the local host (or a
 * verified shadow runner) supplies this observation bound to code_root. */
struct vcs_zcode_shadow_observation {
    uint8_t code_root[32];
    uint32_t frames_replayed;
    uint32_t max_frame_us;
    uint32_t fault_code;
};

/* Persistent Merkle world graph & epoch-versioned hot-swap controller.
 * Threading contract: pure deterministic single-writer value-state controller.
 * Signature verification and shadow-world replay execute read-only off-thread;
 * callers serialize state transitions (or publish immutable copies across an
 * atomic snapshot pointer on the frame boundary). */
struct vcs_zcode_hotswap_world {
    uint8_t asset_graph_root[32];
    uint8_t state_schema_root[32];
    uint8_t world_root[32];
    uint64_t epoch;
    size_t slot_count;
    struct vcs_zcode_hotswap_slot_state slots[VCS_ZCODE_HOTSWAP_MAX_SLOTS];
    size_t quarantine_count;
    bool quarantine_saturated; /* fail-closed when quarantine table fills */
    uint8_t quarantined_code_roots[VCS_ZCODE_HOTSWAP_MAX_QUARANTINE][32];
};

/* Canonical sign / serialize / parse / single & Straus-batch verify for plugin
 * module descriptors. Rejects small-order Ed25519 keys & nonpositive now_unix. */
enum vcs_zcode_hotswap_result vcs_zcode_plugin_module_seal(
    struct vcs_zcode_plugin_module_v1 *mod,
    const uint8_t secret[32], const uint8_t pubkey[32],
    uint8_t *wire_out, size_t wire_cap, size_t *wire_len_out);
enum vcs_zcode_hotswap_result vcs_zcode_plugin_module_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_plugin_module_v1 *out);
enum vcs_zcode_hotswap_result vcs_zcode_plugin_module_verify(
    const struct vcs_zcode_plugin_module_v1 *mod, int64_t now_unix);
enum vcs_zcode_hotswap_result vcs_zcode_plugin_module_verify_batch(
    const struct vcs_zcode_plugin_module_v1 *mods, size_t count,
    int64_t now_unix);

/* Initialize a Merkle world graph with ABI-locked slots (order-invariant
 * world_root derived across sorted slot_ids + asset_graph_root + schema). */
enum vcs_zcode_hotswap_result vcs_zcode_hotswap_world_init(
    struct vcs_zcode_hotswap_world *world,
    const uint8_t asset_graph_root[32],
    const uint8_t state_schema_root[32],
    const struct vcs_zcode_hotswap_slot_spec *specs, size_t spec_count);

/* Recompute order-invariant SHA3-256 world_root over all active slots. */
enum vcs_zcode_hotswap_result vcs_zcode_hotswap_world_root(
    const struct vcs_zcode_hotswap_world *world, uint8_t out_root[32]);

/* Stage a verified plugin module for frame-boundary commit without mutating
 * active slot state. Enforces signature, fail-closed expiry, allowlist,
 * quarantine (+ saturation fail-closed), ABI-root lock, ECS schema lock,
 * capability subset, and host-observed shadow replay evidence. */
enum vcs_zcode_hotswap_result vcs_zcode_hotswap_stage(
    struct vcs_zcode_hotswap_world *world,
    const struct vcs_zcode_plugin_module_v1 *mod,
    const struct vcs_zcode_shadow_observation *shadow_obs,
    const struct vcs_zcode_hotswap_policy *policy,
    int64_t now_unix);

/* Render/simulation thread frame boundary: atomically flip staged -> active,
 * retain rollback snapshot, advance epoch & world_root, and emit latency receipt. */
enum vcs_zcode_hotswap_result vcs_zcode_hotswap_commit_frame(
    struct vcs_zcode_hotswap_world *world, const char *slot_id,
    const struct vcs_zcode_hotswap_policy *policy,
    uint32_t fetch_us, uint32_t compile_us, uint32_t verify_us,
    uint32_t shadow_us, uint32_t commit_us,
    struct vcs_zcode_hotswap_receipt_v1 *receipt_out);

/* Post-frame health guard: if fault_code != 0 or observed_frame_us exceeds
 * slot->max_frame_us, atomically rolls back to the prior code_root, quarantines
 * the offending code_root, advances epoch, and returns VCS_ZCODE_HS_ROLLED_BACK. */
enum vcs_zcode_hotswap_result vcs_zcode_hotswap_report_health(
    struct vcs_zcode_hotswap_world *world, const char *slot_id,
    uint32_t observed_frame_us, uint32_t fault_code,
    uint8_t active_code_root_out[32]);

#endif /* ZCL_VCS_ZCODE_HOTSWAP_GRAPH_H */

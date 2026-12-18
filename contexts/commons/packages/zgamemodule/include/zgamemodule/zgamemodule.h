/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZGAMEMODULE_H
#define ZGAMEMODULE_H

#include <stddef.h>
#include <stdint.h>

#define ZGM_ABI_VERSION 1u
enum zgm_capability {
    ZGM_CAP_SIM = 1, ZGM_CAP_RENDER = 2, ZGM_CAP_AUDIO = 4, ZGM_CAP_UI = 8,
    ZGM_CAP_PIP_DM = 16, ZGM_CAP_TRUSTED_INPROC = 32
};

enum zgm_status {
    ZGM_OK, ZGM_ERR_INVALID, ZGM_ERR_ABI, ZGM_ERR_DIGEST, ZGM_ERR_CAPABILITY,
    ZGM_ERR_STORAGE, ZGM_ERR_SCHEMA, ZGM_ERR_MIGRATE_FAILED, ZGM_ERR_INVARIANT,
    ZGM_ERR_STEP_FAILED, ZGM_ERR_BUDGET, ZGM_ERR_UNVERIFIED, ZGM_ERR_BUSY,
    ZGM_ERR_FRAME, ZGM_ERR_STALE
};

struct zgm_vtable {
    bool (*init_state)(void *state, size_t state_bytes, uint64_t seed);
    bool (*migrate_state)(uint32_t old_ver, uint64_t old_hash, const void *old_state,
                          size_t old_bytes, void *new_state, size_t new_bytes);
    bool (*step)(void *state, size_t state_bytes, const void *input, size_t input_bytes,
                 double dt, uint64_t *out_frame_digest);
    bool (*validate_invariants)(const void *state, size_t state_bytes);
    void (*on_retire)(uint64_t generation, void *user_ctx);
};

struct zgm_manifest {
    uint32_t abi_version;
    uint64_t module_id;
    char name[48];
    uint64_t generation;
    uint8_t image_digest[32];
    uint64_t capabilities;
    uint32_t state_schema_version;
    uint64_t state_schema_hash;
    size_t state_bytes, state_align;
    struct zgm_vtable vtable;
};

struct zgm_policy {
    uint64_t allowed_capabilities;
    bool require_trusted_inproc;
    size_t max_state_bytes;
};

struct zgm_frame { const void *input; size_t input_bytes; };
struct zgm_replay {
    const struct zgm_frame *frames;
    size_t count;
    double dt;
    uint64_t seed, max_frame_budget_us;
    uint64_t (*now_us)(void *ctx);
    void *ctx;
};

struct zgm_verdict {
    bool passed;
    uint8_t image_digest[32];
    uint64_t generation, shadow_digest, seed;
    uint32_t old_schema_ver;
    uint64_t old_schema_hash;
    size_t live_bytes;
    struct zgm_manifest verified;
};

/* Boot uses a null snapshot and zero source fields. Discard verdict on any error. */
enum zgm_status zgm_shadow_verify(const struct zgm_manifest *candidate,
    void *shadow_buf, size_t shadow_cap, const void *live_state, size_t live_bytes,
    uint32_t old_schema_ver, uint64_t old_schema_hash, const struct zgm_replay *replay,
    const struct zgm_policy *policy, struct zgm_verdict *out);

struct zgm_deploy_receipt {
    uint64_t request_ack_us, compile_us, shadow_verify_us, swap_us, r1_proof_us;
    uint64_t frame_p95_us, frame_p99_us, dropped_frames;
    bool rolled_back;
    uint64_t digest;
};

enum zgm_regression {
    ZGM_REG_ACK = 1, ZGM_REG_COMPILE = 2, ZGM_REG_SHADOW = 4, ZGM_REG_SWAP = 8,
    ZGM_REG_PROOF = 16, ZGM_REG_P95 = 32, ZGM_REG_P99 = 64, ZGM_REG_DROPPED = 128
};

uint64_t zgm_receipt_digest(const struct zgm_deploy_receipt *receipt);
enum zgm_status zgm_check_latency_regression(const struct zgm_deploy_receipt *baseline,
    const struct zgm_deploy_receipt *current, double max_ratio, uint32_t *out_flags);

enum zgm_phase { ZGM_EMPTY, ZGM_STAGED, ZGM_ACTIVE, ZGM_RETIRING };
struct zgm_slot {
    struct zgm_manifest manifest;
    enum zgm_phase phase;
    void *state;
    uint64_t retire_fence;
    uint32_t readers;
};

struct zgm_host {
    struct zgm_slot *slots, *active, *previous, *staged;
    uint32_t slot_cap, next;
    void *state_a, *state_b, *user_ctx;
    size_t state_cap;
    struct zgm_policy policy;
    struct zgm_deploy_receipt timings;
    uint64_t seed, last_frame, completed_frame, highest_generation;
    bool has_completion, can_rollback;
};

/* Serialize host operations at the simulation boundary. Pin before dispatching
 * readers and release once per acquisition. Callbacks must never reenter. */
enum zgm_status zgm_host_init(struct zgm_host *host, struct zgm_slot *slots,
    uint32_t slot_cap, void *state_a, void *state_b, size_t state_cap,
    const struct zgm_policy *policy, void *user_ctx);
enum zgm_status zgm_host_stage(struct zgm_host *host, const struct zgm_manifest *manifest,
                               const struct zgm_verdict *verdict);
enum zgm_status zgm_host_acquire(struct zgm_host *host, const struct zgm_slot **out);
enum zgm_status zgm_host_release(struct zgm_host *host, const struct zgm_slot *slot);
enum zgm_status zgm_host_commit_frame(struct zgm_host *host, uint64_t frame_index,
                                      struct zgm_deploy_receipt *out);
enum zgm_status zgm_host_advance_fence(struct zgm_host *host, uint64_t completed_gpu_frame);
enum zgm_status zgm_host_rollback(struct zgm_host *host, uint64_t frame_index,
                                  struct zgm_deploy_receipt *out);
#endif

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGPU_H
#define ZGPU_H

#include <stddef.h>
#include <stdint.h>

enum zgpu_backend_kind {
    ZGPU_BACKEND_CPU_REF, ZGPU_BACKEND_VULKAN, ZGPU_BACKEND_METAL,
    ZGPU_BACKEND_D3D12, ZGPU_BACKEND_GL, ZGPU_BACKEND_CUDA, ZGPU_BACKEND_ROCM
};

enum zgpu_vendor {
    ZGPU_VENDOR_UNKNOWN, ZGPU_VENDOR_CPU, ZGPU_VENDOR_NVIDIA, ZGPU_VENDOR_AMD,
    ZGPU_VENDOR_INTEL, ZGPU_VENDOR_APPLE, ZGPU_VENDOR_QUALCOMM, ZGPU_VENDOR_ARM
};

struct zgpu_caps {
    enum zgpu_backend_kind backend;
    enum zgpu_vendor vendor;
    char device_name[64];
    uint64_t vram_bytes, max_buffer_bytes;
    uint32_t max_workgroup_x, max_workgroup_y, max_workgroup_z;
    bool available, hardware_qualified;
    bool supports_compute, supports_f16, supports_bf16, supports_int8_dp4a;
    bool supports_video_decode, supports_video_encode, unified_memory;
};

struct zgpu_requirements {
    uint64_t min_vram_bytes;
    bool require_qualified, allow_cpu_fallback;
    bool supports_compute, supports_f16, supports_bf16, supports_int8_dp4a;
    bool supports_video_decode, supports_video_encode, unified_memory;
};

struct zgpu_caps zgpu_cpu_caps(void);
bool zgpu_select_best_device(const struct zgpu_caps *devices, size_t count,
                             const struct zgpu_requirements *requirements,
                             struct zgpu_caps *out);

enum zgpu_device_state {
    ZGPU_DEVICE_READY, ZGPU_DEVICE_LOST, ZGPU_DEVICE_RECOVERING, ZGPU_DEVICE_FAILED
};

typedef uint64_t zgpu_buf_t;

enum zgpu_operation {
    ZGPU_OP_VEC_ADD, ZGPU_OP_SAXPY, ZGPU_OP_GEMM, ZGPU_OP_LAYERNORM, ZGPU_OP_PARTICLE_STEP
};

/* Offsets address the backend's reserved arena. Dimensions are operation-specific. */
struct zgpu_job {
    enum zgpu_operation operation;
    size_t dst, a, b;
    size_t m, n, k;
    float parameter;
};

struct zgpu_backend_ops {
    bool (*dispatch)(void *context, const struct zgpu_job *job);
    void *(*map)(void *context, size_t offset, size_t bytes);
    bool (*recover)(void *context);
};

/* Caller-owned metadata. Treat all device and slot fields as read-only after init. */
struct zgpu_slot {
    size_t offset, bytes;
    uint16_t generation;
    bool host_visible;
};

struct zgpu_device {
    struct zgpu_caps caps;
    enum zgpu_device_state state;
    uint32_t epoch;
    size_t vram_budget_bytes, used_bytes, slot_count;
    struct zgpu_slot *slots;
    const struct zgpu_backend_ops *ops;
    void *context;
};

bool zgpu_device_init_cpu(struct zgpu_device *device, void *arena, size_t arena_bytes,
                          size_t vram_budget_bytes, struct zgpu_slot *slots, size_t slot_count);
/* Hardware adapters reserve an arena with a base aligned for their allocations. */
bool zgpu_device_init_backend(struct zgpu_device *device, const struct zgpu_caps *caps,
                              const struct zgpu_backend_ops *ops, void *context,
                              size_t vram_budget_bytes, struct zgpu_slot *slots, size_t slot_count);
bool zgpu_device_mark_lost(struct zgpu_device *device);
bool zgpu_device_recover(struct zgpu_device *device);
bool zgpu_caps_json(const struct zgpu_device *device, char *buf, size_t capacity);

zgpu_buf_t zgpu_alloc(struct zgpu_device *device, size_t bytes, size_t alignment, bool host_visible);
bool zgpu_free(struct zgpu_device *device, zgpu_buf_t handle);
void *zgpu_map(const struct zgpu_device *device, zgpu_buf_t handle);

/* SAXPY updates y; GEMM accumulates into row-major C. Layernorm normalizes each row.
 * Particle buffers contain xyz triples. Each output must have its own allocation. */
bool zgpu_dispatch_vec_add_f32(struct zgpu_device *device, zgpu_buf_t dst,
                              zgpu_buf_t a, zgpu_buf_t b, size_t n);
bool zgpu_dispatch_saxpy_f32(struct zgpu_device *device, zgpu_buf_t y,
                            zgpu_buf_t x, size_t n, float alpha);
bool zgpu_dispatch_gemm_f32(struct zgpu_device *device, zgpu_buf_t c,
                           zgpu_buf_t a, zgpu_buf_t b, size_t m, size_t n, size_t k);
bool zgpu_dispatch_layernorm_f32(struct zgpu_device *device, zgpu_buf_t dst,
                                zgpu_buf_t x, size_t rows, size_t cols, float epsilon);
bool zgpu_dispatch_particle_step_f32(struct zgpu_device *device, zgpu_buf_t positions,
                                    zgpu_buf_t velocities, size_t count, float dt);

enum zgpu_quality_tier {
    ZGPU_QUALITY_ULTRA, ZGPU_QUALITY_HIGH, ZGPU_QUALITY_MEDIUM,
    ZGPU_QUALITY_LOW, ZGPU_QUALITY_POWER_SAVE
};

struct zgpu_governor {
    enum zgpu_quality_tier tier;
    unsigned slow_samples, cool_samples;
};

enum zgpu_quality_tier zgpu_governor_update(struct zgpu_governor *governor,
                                           uint32_t frame_us, uint32_t target_frame_us,
                                           int32_t temp_milli_c, unsigned battery_pct,
                                           bool on_ac_power);

struct zgpu_verify_report {
    double max_abs_err, max_rel_err;
    size_t mismatch_count, first_mismatch_idx;
};

bool zgpu_verify_f32(const float *ref, const float *got, size_t n, float abs_tol, float rel_tol,
                     struct zgpu_verify_report *out);

enum { ZGPU_MAX_PASSES = 32, ZGPU_MAX_RESOURCES = 32,
       ZGPU_MAX_BARRIERS = (ZGPU_MAX_PASSES + 1) * ZGPU_MAX_RESOURCES };

enum zgpu_pass_kind { ZGPU_PASS_GRAPHICS, ZGPU_PASS_COMPUTE, ZGPU_PASS_TRANSFER };
enum zgpu_resource_kind {
    ZGPU_RES_BUFFER, ZGPU_RES_IMAGE_2D, ZGPU_RES_DEPTH_STENCIL, ZGPU_RES_SHADOW_MAP
};
enum zgpu_state {
    ZGPU_STATE_UNDEFINED, ZGPU_STATE_TRANSFER_DST, ZGPU_STATE_SHADER_READ,
    ZGPU_STATE_SHADER_WRITE, ZGPU_STATE_COLOR_ATTACHMENT, ZGPU_STATE_DEPTH_WRITE,
    ZGPU_STATE_PRESENT, ZGPU_STATE_TRANSFER_SRC
};
enum zgpu_stage {
    ZGPU_STAGE_TRANSFER = 1, ZGPU_STAGE_GRAPHICS = 2, ZGPU_STAGE_COMPUTE = 4,
    ZGPU_STAGE_COLOR = 8, ZGPU_STAGE_DEPTH = 16, ZGPU_STAGE_PRESENT = 32
};
enum zgpu_access {
    ZGPU_ACCESS_TRANSFER_WRITE = 1, ZGPU_ACCESS_SHADER_READ = 2,
    ZGPU_ACCESS_SHADER_WRITE = 4, ZGPU_ACCESS_COLOR_WRITE = 8,
    ZGPU_ACCESS_DEPTH_WRITE = 16, ZGPU_ACCESS_TRANSFER_READ = 32
};

struct zgpu_resource {
    enum zgpu_resource_kind kind;
    size_t bytes, alignment;
    bool imported, present;
    enum zgpu_state initial;
};

/* Array indices are stable IDs. Each logical version has at most one writer.
 * Zero means unused in a pass. Presentation is an imported image's final use. */
struct zgpu_pass {
    enum zgpu_pass_kind kind;
    enum zgpu_state use[ZGPU_MAX_RESOURCES];
};

struct zgpu_graph {
    unsigned pass_count, resource_count;
    struct zgpu_resource resources[ZGPU_MAX_RESOURCES];
    struct zgpu_pass passes[ZGPU_MAX_PASSES];
};

struct zgpu_barrier {
    unsigned src_stage, dst_stage, src_access, dst_access;
    enum zgpu_state old_layout, new_layout;
    unsigned resource_id, before_pass; /* scheduled index, count for frame exit */
    uint32_t alias_mask; /* prior overlapping resource IDs requiring a memory fence */
};

struct zgpu_lifetime {
    unsigned first_pass, last_pass; /* inclusive, ZGPU_MAX_PASSES if unused */
    size_t offset; /* SIZE_MAX for imports and unused resources */
};

struct zgpu_plan {
    unsigned count, order[ZGPU_MAX_PASSES], barrier_count;
    struct zgpu_barrier barriers[ZGPU_MAX_BARRIERS];
    struct zgpu_lifetime life[ZGPU_MAX_RESOURCES];
    size_t unaliased_bytes, aliased_bytes;
    double savings_pct;
    uint8_t digest[32];
    bool valid;
};

struct zgpu_graph_backend_ops {
    bool (*begin_frame)(void *, const struct zgpu_graph *, const struct zgpu_plan *);
    bool (*emit_barrier)(void *, const struct zgpu_barrier *);
    bool (*execute_pass)(void *, unsigned pass_id);
    bool (*end_frame)(void *, bool commit);
    bool (*query_timestamps)(void *, unsigned pass_id, uint64_t *begin, uint64_t *end);
};

/* Compile includes placement. The placement step alone takes an ordered plan
 * and invalidates its barriers and digest. Treat compiled inputs as immutable. */
bool zgpu_graph_alias_memory(const struct zgpu_graph *graph, struct zgpu_plan *plan);
bool zgpu_graph_compile(const struct zgpu_graph *graph, struct zgpu_plan *plan);
bool zgpu_graph_exec_cpu_ref(const struct zgpu_graph *graph, const struct zgpu_plan *plan);
bool zgpu_graph_execute(const struct zgpu_graph *graph, const struct zgpu_plan *plan,
                        const struct zgpu_graph_backend_ops *ops, void *context);

#endif

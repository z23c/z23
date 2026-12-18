/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCOMPUTE_H
#define ZCOMPUTE_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZCOMP_CAP_CPU_X86 = 1,
    ZCOMP_CAP_CPU_ARM64 = 2,
    ZCOMP_CAP_GPU_COMPUTE = 4,
    ZCOMP_CAP_MEDIA = 8,
    ZCOMP_MAX_JOBS = 64,
    ZCOMP_MAX_WORKERS = 64
};

typedef struct {
    uint32_t caps, cores, ram_mib, vram_mib, link_mbps, rtt_us;
    uint32_t thermal_pct; /* Percentage of throughput lost, 100 disables. */
    bool is_local;
} zcomp_worker;

typedef struct {
    uint32_t job_id, required_caps;
    uint64_t allowed_workers; /* Bit i permits worker i. */
    uint64_t input_bytes, output_bytes, estimated_local_us;
    uint32_t min_ram_mib, min_vram_mib;
    uint32_t dep_ids[ZCOMP_MAX_JOBS];
    size_t dep_count;
    uint64_t input_digest;
} zcomp_job;

typedef struct {
    uint64_t input_digest, toolchain_digest, output_digest, saved_us;
} zcomp_result;

typedef struct {
    zcomp_result *slots;
    size_t capacity, count;
} zcomp_cache;

typedef struct {
    uint32_t job_id;
    size_t worker; /* SIZE_MAX for cache hits. */
    uint64_t transfer_us, exec_us, output_digest, saved_us;
} zcomp_placement;

typedef struct {
    const zcomp_worker *workers;
    size_t worker_count;
    const zcomp_job *jobs;
    size_t job_count;
    uint64_t toolchain_digest;
    zcomp_cache *cache;
    zcomp_placement placements[ZCOMP_MAX_JOBS];
    size_t count;
} zcomp_plan;

typedef struct {
    size_t preserved_completed, reassigned_jobs, cache_hits, unschedulable_jobs;
    uint64_t new_makespan_us, digest;
} zcomp_replan_result;

uint64_t zcomp_digest(const void *data, size_t len);
bool zcomp_cache_put(zcomp_cache *cache, zcomp_result result);
bool zcomp_cache_get(zcomp_cache *cache, uint64_t input, uint64_t toolchain,
                     zcomp_result *out);
/* Writes job indices in dependency order. */
bool zcomp_topo_schedule(const zcomp_plan *plan, size_t order[ZCOMP_MAX_JOBS]);
bool zcomp_assign(zcomp_plan *plan);
/* Returns bytes excluding NUL, or zero on error. */
size_t zcomp_plan_json(const zcomp_plan *plan, char *buf, size_t capacity);
/* Invalid input leaves plan and result unchanged; unschedulable work leaves plan unchanged. */
bool zcomp_replan_after_disconnect(zcomp_plan *plan, uint64_t completed_mask,
                                   uint64_t offline_worker_mask, zcomp_replan_result *result);
bool zcomp_should_offload_realtime(const zcomp_worker *local, const zcomp_worker *remote,
                                   uint64_t input_bytes, uint64_t output_bytes,
                                   uint64_t local_exec_us, uint64_t remote_exec_us,
                                   uint64_t frame_budget_us, uint64_t *out_remote_total_us);

#endif

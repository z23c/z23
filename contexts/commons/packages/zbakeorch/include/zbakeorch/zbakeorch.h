/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBAKEORCH_H
#define ZBAKEORCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zbakeorch_target_kind {
    ZBAKEORCH_LIGHTMAP_TILE = 1,
    ZBAKEORCH_IRRADIANCE_PROBE = 2
};

struct zbakeorch_scope {
    uint64_t world_root_hash;
    uint64_t lighting_cfg_hash;
    uint32_t integrator_version;
};

struct zbakeorch_work_key {
    uint64_t world_root_hash;
    uint64_t lighting_cfg_hash;
    uint32_t integrator_version;
    uint32_t target_kind;
    uint32_t tile_x;
    uint32_t tile_y;
    uint64_t sample_start;
    uint64_t sample_count;
};

struct zbakeorch_work_unit {
    struct zbakeorch_work_key key;
    uint32_t texel_width;
    uint32_t texel_height;
};

struct zbakeorch_lightmap_cfg {
    struct zbakeorch_scope scope;
    uint32_t width;
    uint32_t height;
    uint32_t tile_width;
    uint32_t tile_height;
    uint64_t total_samples;
    uint64_t samples_per_unit;
};

struct zbakeorch_probe_cfg {
    struct zbakeorch_scope scope;
    uint32_t probe_count;
    uint64_t total_samples;
    uint64_t samples_per_unit;
};

bool zbakeorch_key_is_valid(const struct zbakeorch_work_key *key);
bool zbakeorch_unit_is_valid(const struct zbakeorch_work_unit *unit);
bool zbakeorch_same_target(const struct zbakeorch_work_key *a,
                           const struct zbakeorch_work_key *b);

size_t zbakeorch_lightmap_unit_count(const struct zbakeorch_lightmap_cfg *cfg);
size_t zbakeorch_probe_unit_count(const struct zbakeorch_probe_cfg *cfg);
bool zbakeorch_partition_lightmap(const struct zbakeorch_lightmap_cfg *cfg,
                                  struct zbakeorch_work_unit *units, size_t cap,
                                  size_t *out_count);
bool zbakeorch_partition_probes(const struct zbakeorch_probe_cfg *cfg,
                                struct zbakeorch_work_unit *units, size_t cap,
                                size_t *out_count);

enum zbakeorch_admit_result {
    ZBAKEORCH_ADMIT_OK = 0,
    ZBAKEORCH_ADMIT_INVALID = 1,
    ZBAKEORCH_ADMIT_WORLD_MISMATCH = 2,
    ZBAKEORCH_ADMIT_CONFIG_MISMATCH = 3,
    ZBAKEORCH_ADMIT_INTEGRATOR_MISMATCH = 4,
    ZBAKEORCH_ADMIT_DUPLICATE = 5,
    ZBAKEORCH_ADMIT_OVERLAP = 6,
    ZBAKEORCH_ADMIT_FULL = 7
};

struct zbakeorch_admission {
    struct zbakeorch_scope scope;
    struct zbakeorch_work_unit *units;
    size_t count;
    size_t cap;
};

bool zbakeorch_admission_init(struct zbakeorch_admission *admission,
                              struct zbakeorch_work_unit *storage, size_t cap,
                              const struct zbakeorch_scope *scope);
enum zbakeorch_admit_result zbakeorch_admit(
    struct zbakeorch_admission *admission,
    const struct zbakeorch_work_unit *unit);

struct zbakeorch_shard {
    struct zbakeorch_work_unit unit;
    const double *radiance;
};

struct zbakeorch_merge_result {
    double sum[3];
    double compensation[3];
    uint64_t sample_count;
};

bool zbakeorch_merge_canonical(const struct zbakeorch_shard *shards,
                               size_t shard_count,
                               struct zbakeorch_merge_result *out);

struct zbakeorch_aabb {
    int64_t min[3];
    int64_t max[3];
};

struct zbakeorch_cell_grid {
    uint32_t extent[3];
    uint8_t *cells;
    size_t cell_count;
};

enum zbakeorch_dependency_coverage {
    ZBAKEORCH_COVERAGE_COMPLETE = 0,
    ZBAKEORCH_COVERAGE_UNCERTAIN = 1
};

bool zbakeorch_invalidate_cells(const struct zbakeorch_cell_grid *grid,
                                const struct zbakeorch_aabb *dirty,
                                uint64_t indirect_bounce_radius_cells,
                                enum zbakeorch_dependency_coverage coverage,
                                struct zbakeorch_aabb *out_invalidated);

uint64_t zbakeorch_work_key_digest(const struct zbakeorch_work_key *key);
uint64_t zbakeorch_merge_digest(const struct zbakeorch_merge_result *result);

enum zbakeorch_lease_state {
    ZBAKEORCH_PENDING = 0,
    ZBAKEORCH_LEASED = 1,
    ZBAKEORCH_CACHED = 2,
    ZBAKEORCH_COMPLETED = 3
};

struct zbakeorch_worker {
    uint64_t worker_id;
    bool has_gpu;
    uint32_t cores;
    uint32_t vram_mib;
    size_t max_inflight;
    bool online;
};

struct zbakeorch_lease {
    struct zbakeorch_work_unit unit;
    uint64_t key_digest;
    enum zbakeorch_lease_state state;
    uint64_t worker_id;
    uint64_t attempt;
    uint64_t lease_expiry_ms;
    uint64_t result_digest;
    bool dirty;
};

struct zbakeorch_pool {
    struct zbakeorch_worker *workers;
    size_t worker_count;
    struct zbakeorch_lease *leases;
    size_t lease_count;
    size_t lease_cap;
};

/* Storage is disjoint and caller-owned. Serialize operations on a pool.
 * Worker configuration is fixed. Set online to true to reconnect a worker
 * after disconnect; use worker_disconnect to take it offline. */
bool zbakeorch_pool_init(struct zbakeorch_pool *pool,
                         struct zbakeorch_worker *workers, size_t worker_count,
                         struct zbakeorch_lease *leases, size_t lease_cap,
                         const struct zbakeorch_work_unit *units, size_t unit_count);
bool zbakeorch_pool_seed_cache(struct zbakeorch_pool *pool,
                               uint64_t key_digest, uint64_t result_digest);
/* Project a half-open cell box onto lightmap texel XY. Use the per-unit mask
 * for probes or other cell-to-target mappings. */
bool zbakeorch_pool_mark_dirty_tiles(struct zbakeorch_pool *pool,
                                     const struct zbakeorch_aabb *dirty);
bool zbakeorch_pool_mark_dirty_mask(struct zbakeorch_pool *pool,
                                    const uint8_t *dirty, size_t count);
/* Returns a live view. Copy the worker ID, digest and attempt for dispatch.
 * Completions at or after lease_expiry_ms fail closed without mutating state. */
const struct zbakeorch_lease *zbakeorch_pool_assign(struct zbakeorch_pool *pool,
                                                   uint64_t now_ms,
                                                   uint64_t duration_ms);
bool zbakeorch_pool_complete(struct zbakeorch_pool *pool, uint64_t worker_id,
                             uint64_t key_digest, uint64_t attempt,
                             uint64_t now_ms, uint64_t result_digest);
bool zbakeorch_pool_worker_disconnect(struct zbakeorch_pool *pool,
                                      uint64_t worker_id);
bool zbakeorch_pool_expire(struct zbakeorch_pool *pool, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPLAYBENCH_H
#define ZPLAYBENCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZPLAYBENCH_NAME_CAP = 32,
    ZPLAYBENCH_REASON_CAP = 12
};

struct zpb_profile {
    char name[ZPLAYBENCH_NAME_CAP];
    uint64_t budget_us;
};

struct zpb_tick {
    double cpu_us;
    double gpu_us;
    uint64_t vram_bytes;
    uint64_t ram_bytes;
    uint32_t streaming_stalls;
    uint32_t physics_substeps;
    int32_t command;
};

struct zpb_scenario {
    const char *name;
    const struct zpb_tick *ticks;
    size_t tick_count;
};

struct zpb_frame {
    uint32_t tick;
    uint32_t streaming_stalls;
    uint32_t physics_substeps;
    int32_t command;
    uint64_t cpu_us;
    uint64_t gpu_us;
    uint64_t frame_us;
    uint64_t vram_bytes;
    uint64_t ram_bytes;
    uint64_t state_digest;
};

struct zpb_stats {
    uint64_t count;
    uint64_t min_us;
    uint64_t mean_us;
    uint64_t mean_remainder;
    uint64_t p50_us;
    uint64_t p95_us;
    uint64_t p99_us;
    uint64_t max_us;
    uint64_t jitter_variance_us2;
    uint64_t jitter_variance_remainder;
    uint64_t jitter_stddev_us;
    uint64_t jitter_stddev_milli_us;
    uint64_t hitches;
};

struct zpb_run {
    char profile[ZPLAYBENCH_NAME_CAP];
    char scenario[ZPLAYBENCH_NAME_CAP];
    uint64_t budget_us;
    struct zpb_frame *frames;
    size_t frame_count;
    size_t frame_capacity;
    struct zpb_stats cpu;
    struct zpb_stats gpu;
    struct zpb_stats frame;
    uint64_t max_vram_bytes;
    uint64_t max_ram_bytes;
    uint64_t streaming_stalls;
    uint64_t physics_substeps;
    uint64_t state_digest;
    uint64_t report_digest;
};

struct zpb_storage {
    struct zpb_frame *frames;
    size_t frame_capacity;
    uint64_t *scratch;
    size_t scratch_capacity;
};

struct zpb_gates {
    uint64_t p95_budget_us;
    uint64_t max_vram_bytes;
    uint64_t p95_tolerance_us;
    uint64_t vram_tolerance_bytes;
    uint64_t ram_tolerance_bytes;
    uint64_t hitch_tolerance;
};

enum zpb_verdict_level {
    ZPB_PASS = 0,
    ZPB_WARN = 1,
    ZPB_FAIL = 2
};

enum zpb_reason_code {
    ZPB_REASON_NONE = 0,
    ZPB_REASON_PROFILE_MISMATCH,
    ZPB_REASON_SCENARIO_MISMATCH,
    ZPB_REASON_P95_BUDGET,
    ZPB_REASON_P95_REGRESSION,
    ZPB_REASON_VRAM_CEILING,
    ZPB_REASON_VRAM_REGRESSION,
    ZPB_REASON_STREAMING_STALLS,
    ZPB_REASON_HITCH_REGRESSION,
    ZPB_REASON_STATE_DIGEST,
    ZPB_REASON_RAM_REGRESSION
};

struct zpb_reason {
    enum zpb_reason_code code;
    enum zpb_verdict_level level;
    uint64_t observed;
    uint64_t limit;
};

struct zpb_verdict {
    enum zpb_verdict_level level;
    size_t reason_count;
    struct zpb_reason reasons[ZPLAYBENCH_REASON_CAP];
    uint64_t baseline_digest;
    uint64_t candidate_digest;
    uint64_t digest;
};

typedef bool (*zplaybench_step_fn)(void *world, uint32_t tick,
                                   int32_t command, uint64_t *state);

bool zplaybench_profile_hz(struct zpb_profile *out, const char *name,
                           uint32_t refresh_hz);
bool zplaybench_duration_us(double value, uint64_t *out);
size_t zplaybench_rank_index(size_t count, unsigned percentile);

/* Percentiles use nearest rank. Mean remainder is divided by count; variance
 * remainder is divided by count squared. Jitter is population standard
 * deviation, truncated to whole and thousandths of a microsecond. */
bool zplaybench_stats(const uint64_t *samples, size_t count,
                      uint64_t budget_us, uint64_t *scratch,
                      size_t scratch_capacity, struct zpb_stats *out);

/* The step callback supplies post-tick state. Frame time is max(CPU, GPU).
 * Input durations are truncated to whole microseconds before recording. */
bool zplaybench_run(const struct zpb_scenario *scenario,
                    const struct zpb_profile *profile,
                    const struct zpb_storage *storage, void *world,
                    zplaybench_step_fn step, struct zpb_run *out);

uint64_t zplaybench_report_digest(const struct zpb_run *report);

bool zplaybench_compare(const struct zpb_run *baseline,
                        const struct zpb_run *candidate,
                        const struct zpb_gates *gates,
                        struct zpb_verdict *out);

const char *zplaybench_verdict_name(enum zpb_verdict_level level);
const char *zplaybench_reason_name(enum zpb_reason_code code);

/* Open-world qualification. Durations are microseconds. Positions are metres.
 * The opening sample is stationary: no displacement has been observed yet.
 * Each later sample is stationary when its 3D speed is at most
 * stationary_speed_eps_mps. Uncapped frame time is max(CPU, GPU), measured
 * apart from paced presentation time. Scratch holds at least 2 * count
 * uint64_t values. Invalid input returns false and zeroes out when out does
 * not alias the inputs. */
enum {
    ZPB_OW_FAIL_P95 = 1 << 0,
    ZPB_OW_FAIL_P99 = 1 << 1,
    ZPB_OW_FAIL_STALLS = 1 << 2,
    ZPB_OW_FAIL_MISSING_COLLISION = 1 << 3,
    ZPB_OW_FAIL_STATIONARY = 1 << 4,
    ZPB_OW_FAIL_TRAVEL = 1 << 5,
    ZPB_OW_FAIL_RAM = 1 << 6,
    ZPB_OW_FAIL_VRAM = 1 << 7,
    ZPB_OW_FAIL_TIMESTEP = 1 << 8
};

struct zpb_ow_sample {
    double uncapped_cpu_us;
    double uncapped_gpu_us;
    double paced_frame_us;
    double pos_x_m;
    double pos_y_m;
    double pos_z_m;
    double dt_s;
    uint64_t ram_bytes;
    uint64_t vram_bytes;
    uint32_t streaming_stalls;
    uint32_t missing_collision_tiles;
    uint64_t authored_instances;
    uint64_t resident_instances;
    uint64_t visible_instances;
};

struct zpb_ow_targets {
    uint64_t p95_max_us;
    uint64_t p99_max_us;
    uint64_t max_streaming_stalls;
    uint64_t max_missing_collision_tiles;
    double max_stationary_fraction;
    double stationary_speed_eps_mps;
    double min_travel_distance_m;
    double world_extent_m;
    uint64_t max_ram_bytes;
    uint64_t max_vram_bytes;
    double min_dt_s;
    double max_dt_s;
    bool require_uncapped_distinct;
};

struct zpb_ow_report {
    struct zpb_stats uncapped_cpu;
    struct zpb_stats uncapped_gpu;
    struct zpb_stats uncapped_frame;
    struct zpb_stats paced_frame;
    double total_travel_m;
    uint64_t stationary_ticks;
    double stationary_fraction;
    uint64_t peak_ram_bytes;
    uint64_t peak_vram_bytes;
    uint64_t streaming_stalls;
    uint64_t missing_collision_tiles;
    uint64_t peak_authored_instances;
    uint64_t peak_resident_instances;
    uint64_t peak_visible_instances;
    double span_x_m;
    double span_z_m;
    uint32_t fail_flags;
    bool passed;
    uint64_t digest;
    size_t sample_count;
};

struct zpb_ow_storage {
    uint64_t *scratch;
    size_t scratch_capacity;
};

bool zplaybench_ow_targets_1080p60(struct zpb_ow_targets *out);

bool zplaybench_ow_qualify(const struct zpb_ow_sample *samples, size_t count,
                           const struct zpb_ow_targets *targets,
                           const struct zpb_ow_storage *storage,
                           struct zpb_ow_report *out);

#ifdef __cplusplus
}
#endif

#endif

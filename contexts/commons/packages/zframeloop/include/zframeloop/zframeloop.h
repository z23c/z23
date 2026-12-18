/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFRAMELOOP_H
#define ZFRAMELOOP_H

#include <stdbool.h>
#include <stdint.h>

#define ZFRAMELOOP_STAGE_COUNT 6u
#define ZFRAMELOOP_HISTORY_CAP 64u

enum zframeloop_stage {
    ZFRAMELOOP_INPUT = 0,
    ZFRAMELOOP_PHYSICS = 1,
    ZFRAMELOOP_ANIMATION = 2,
    ZFRAMELOOP_WORLD_TX = 3,
    ZFRAMELOOP_AUDIO = 4,
    ZFRAMELOOP_RENDER = 5,
    ZFRAMELOOP_STAGE_NONE = ZFRAMELOOP_STAGE_COUNT
};

enum zframeloop_status {
    ZFRAMELOOP_OK = 0,
    ZFRAMELOOP_CLAMPED = 1,
    ZFRAMELOOP_STAGE_FAILED = 2,
    ZFRAMELOOP_INVALID = 3,
    ZFRAMELOOP_OVERFLOW = 4
};

enum zframeloop_alert {
    ZFRAMELOOP_ALERT_STAGE_CPU = 0,
    ZFRAMELOOP_ALERT_STAGE_GPU = 1,
    ZFRAMELOOP_ALERT_FRAME_CPU_P95 = 2,
    ZFRAMELOOP_ALERT_FRAME_GPU_P95 = 3,
    ZFRAMELOOP_ALERT_QUALITY_DOWN = 4,
    ZFRAMELOOP_ALERT_QUALITY_UP = 5
};

struct zframeloop_stage_info {
    uint64_t tick;
    uint64_t frame;
    uint64_t fixed_dt_ns;
    uint64_t alpha_num;
    uint64_t alpha_den;
    uint32_t quality_tier;
    enum zframeloop_stage stage;
};

struct zframeloop_measurement {
    uint64_t cpu_us;
    uint64_t gpu_us;
};

struct zframeloop_budget {
    uint64_t cpu_us;
    uint64_t gpu_us;
};

typedef bool (*zframeloop_stage_fn)(void *user,
    const struct zframeloop_stage_info *info,
    struct zframeloop_measurement *measurement);
typedef void (*zframeloop_alert_fn)(void *user, enum zframeloop_stage stage,
    enum zframeloop_alert alert, uint64_t observed, uint64_t threshold);

struct zframeloop_config {
    uint64_t fixed_dt_ns;
    uint64_t frame_cpu_budget_us;
    uint64_t frame_gpu_budget_us;
    struct zframeloop_budget stage_budget[ZFRAMELOOP_STAGE_COUNT];
    zframeloop_stage_fn stages[ZFRAMELOOP_STAGE_COUNT];
    zframeloop_alert_fn alert;
    void *user;
    uint32_t max_catchup_steps;
    uint32_t history_size;
    uint32_t down_after;
    uint32_t up_after;
    uint32_t recovery_permille;
    uint32_t min_tier;
    uint32_t max_tier;
    uint32_t initial_tier;
};

struct zframeloop_stage_stats {
    uint64_t calls;
    uint64_t cpu_us;
    uint64_t gpu_us;
    uint64_t last_cpu_us;
    uint64_t last_gpu_us;
    uint64_t cpu_overruns;
    uint64_t gpu_overruns;
};

struct zframeloop_frame_stats {
    uint64_t cpu_us;
    uint64_t gpu_us;
    uint64_t dropped_ticks;
    uint64_t dropped_ns;
    uint64_t stage_calls;
    uint32_t ticks;
    enum zframeloop_stage failed_stage;
    enum zframeloop_status status;
};

struct zframeloop {
    struct zframeloop_config config;
    struct zframeloop_stage_stats stages[ZFRAMELOOP_STAGE_COUNT];
    struct zframeloop_frame_stats last_frame;
    uint64_t accumulator_ns;
    uint64_t tick;
    uint64_t frames;
    uint64_t digest;
    uint64_t dropped_ticks;
    uint64_t dropped_ns;
    uint64_t alpha_num;
    uint64_t alpha_den;
    uint64_t cpu_history[ZFRAMELOOP_HISTORY_CAP];
    uint64_t gpu_history[ZFRAMELOOP_HISTORY_CAP];
    uint64_t p95_cpu_us;
    uint64_t p95_gpu_us;
    uint32_t quality_tier;
    uint32_t history_count;
    uint32_t history_next;
    uint32_t overrun_streak;
    uint32_t recovery_streak;
};

struct zframeloop_result {
    uint64_t dropped_ticks;
    uint64_t digest;
    uint32_t ticks;
    enum zframeloop_stage failed_stage;
    enum zframeloop_status status;
};

void zframeloop_config_default(struct zframeloop_config *config);
bool zframeloop_init(struct zframeloop *loop,
                     const struct zframeloop_config *config);
struct zframeloop_result zframeloop_frame(struct zframeloop *loop,
                                          uint64_t delta_ns);
uint64_t zframeloop_digest(const struct zframeloop *loop);

#endif

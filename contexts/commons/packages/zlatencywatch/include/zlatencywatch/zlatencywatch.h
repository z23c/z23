/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLATENCYWATCH_H
#define ZLATENCYWATCH_H

#include <stddef.h>
#include <stdint.h>

#define ZLW_WINDOW_MAX 256u
#define ZLW_JSONL_MAX 16384u
#define ZLW_CARD_JSON_MAX 768u

enum zlw_stage {
    ZLW_STAGE_REQUEST_ACK, ZLW_STAGE_PREVIEW, ZLW_STAGE_CODEGEN,
    ZLW_STAGE_COMPILE, ZLW_STAGE_LINK, ZLW_STAGE_DELIVERY,
    ZLW_STAGE_SHADOW_VERIFY, ZLW_STAGE_FRAME_SWAP, ZLW_STAGE_R1_PROOF,
    ZLW_STAGE_COUNT
};

/* Set a stage bit at its enum index or an auxiliary field bit below. */
enum zlw_sample_field {
    ZLW_HAS_ACTIVATION = 1u << ZLW_STAGE_COUNT,
    ZLW_HAS_TOTAL = ZLW_HAS_ACTIVATION << 1,
    ZLW_HAS_FRAME_P99 = ZLW_HAS_TOTAL << 1,
    ZLW_HAS_ROLLBACK_COUNT = ZLW_HAS_FRAME_P99 << 1,
    ZLW_HAS_BUILD_TOTAL = ZLW_HAS_ROLLBACK_COUNT << 1
};

struct zlw_sample {
    uint32_t present;
    uint64_t stage_us[ZLW_STAGE_COUNT];
    uint64_t activation_us, total_us, build_total_us, frame_p99_us, rollback_count;
};

struct zlw_config {
    uint16_t window, min_samples, recovery_samples, cooldown_samples;
};

#define ZLW_DEFAULT_CONFIG {32, 8, 8, 32}

struct zlw_stats {
    uint16_t count;
    uint64_t p50_us, p95_us, p99_us, max_us, mean_us;
};

struct zlw_stage_report {
    struct zlw_stats current, baseline;
    uint32_t active_causes; /* bit at the corresponding zlw_cause index */
};

struct zlw_report {
    struct zlw_stage_report stage[ZLW_STAGE_COUNT];
    struct zlw_stats activation, total, build_total, frame_p99;
    uint64_t rollback_count;
    bool rollback_known;
};

enum zlw_severity {
    ZLW_P0_FRAME_DROP, ZLW_P1_BUDGET_BREACH, ZLW_P2_DRIFT_20PCT
};

enum zlw_cause {
    ZLW_CAUSE_SWAP_LIMIT, ZLW_CAUSE_FRAME_P99, ZLW_CAUSE_ROLLBACK,
    ZLW_CAUSE_BUDGET, ZLW_CAUSE_DRIFT, ZLW_CAUSE_COUNT
};

struct zlw_ratio {
    uint64_t numerator, denominator; /* denominator zero means unavailable */
};

struct zlw_work_card {
    enum zlw_stage stage;
    enum zlw_cause cause;
    enum zlw_severity severity;
    uint64_t baseline_p95_us, observed_p95_us, trigger_value;
    struct zlw_ratio regression_ratio;
    const char *dedup_key, *stage_name, *cause_code, *owner, *reproducer;
};

/* Storage layout for callers. Use the API to change its contents. */
struct zlw_window {
    uint64_t ring[ZLW_WINDOW_MAX], sorted[ZLW_WINDOW_MAX];
    uint16_t count, next;
};

struct zlw_alarm {
    struct zlw_work_card card;
    uint16_t red, recovery, cooldown;
    bool active, pending;
};

struct zlw_watch {
    struct zlw_config config;
    struct zlw_window current[ZLW_STAGE_COUNT], baseline[ZLW_STAGE_COUNT];
    struct zlw_window activation, total, build_total, frame_p99;
    struct zlw_alarm budget[ZLW_STAGE_COUNT], drift[ZLW_STAGE_COUNT];
    struct zlw_alarm frame[ZLW_CAUSE_BUDGET];
    uint64_t rollback_count;
    bool rollback_known;
};

/* Invalid input returns false and leaves caller state unchanged. */
bool zlw_init(struct zlw_watch *watch, struct zlw_config config);
bool zlw_ingest_sample(struct zlw_watch *watch, const struct zlw_sample *sample);
bool zlw_ingest_jsonl_line(struct zlw_watch *watch, const char *line, size_t len);
bool zlw_analyze(const struct zlw_watch *watch, struct zlw_report *report);
uint64_t zlw_stage_budget_us(enum zlw_stage stage);

/* Drain up to capacity proposals. Pending proposals survive a short drain. */
size_t zlw_emit_work_cards(struct zlw_watch *watch, struct zlw_work_card *out,
                           size_t capacity);
/* Returns zero on invalid input or insufficient space, else bytes before NUL. */
size_t zlw_format_work_card(const struct zlw_work_card *card, char *out,
                            size_t capacity);

#endif

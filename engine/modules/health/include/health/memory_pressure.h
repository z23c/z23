/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: deterministic RSS pressure classification and bounded trim coordination.
 */
#ifndef ZCL_HEALTH_MEMORY_PRESSURE_H
#define ZCL_HEALTH_MEMORY_PRESSURE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum zcl_mem_pressure_level {
    ZCL_MEM_PRESSURE_OK = 0,
    ZCL_MEM_PRESSURE_ELEVATED = 1,
    ZCL_MEM_PRESSURE_HIGH = 2,
    ZCL_MEM_PRESSURE_CRITICAL = 3,
};
struct zcl_mem_pressure_policy {
    uint64_t elevated_bytes, high_bytes, critical_bytes;
    uint64_t hysteresis_bytes, trim_cooldown_ms;
};
#define ZCL_MEM_PRESSURE_MAX_HOOKS 16
#define ZCL_MEM_PRESSURE_NAME_MAX 40
typedef uint64_t (*zcl_mem_trim_fn)(enum zcl_mem_pressure_level level, void *ctx);
struct zcl_mem_pressure_hook {
    char name[ZCL_MEM_PRESSURE_NAME_MAX];
    enum zcl_mem_pressure_level min_level;
    zcl_mem_trim_fn fn;
    void *ctx;
};
/* Single-owner state: callers serialize access. Hooks must not mutate or
 * recursively sample this coordinator. Counters/reclaimed sums saturate.
 * Clock regressions (including wrap) suppress timed trims until the clock
 * catches up; escalation always dispatches and establishes a fresh baseline.
 * No subsystem, timer, OS RSS reader or thread is installed by this module. */
struct zcl_mem_pressure {
    struct zcl_mem_pressure_policy policy;
    struct zcl_mem_pressure_hook hooks[ZCL_MEM_PRESSURE_MAX_HOOKS];
    enum zcl_mem_pressure_level level;
    bool initialized, has_trimmed;
    uint64_t last_trim_ms;
    uint64_t sample_count, peak_rss_bytes, last_rss_bytes;
    uint64_t level_transitions, trim_runs, total_reclaimed_bytes;
};
bool zcl_mem_pressure_init(struct zcl_mem_pressure *mp, const struct zcl_mem_pressure_policy *policy);
/* Copies at most 39 name bytes; invalid/empty names, levels and full registries
 * return -1. Slots are reused after unregister (no persistent handle identity). */
int zcl_mem_pressure_register_hook(struct zcl_mem_pressure *mp, const char *name,
    enum zcl_mem_pressure_level min_level, zcl_mem_trim_fn fn, void *ctx);
bool zcl_mem_pressure_unregister_hook(struct zcl_mem_pressure *mp, int slot);
enum zcl_mem_pressure_level zcl_mem_pressure_sample(struct zcl_mem_pressure *mp,
    uint64_t rss_bytes, uint64_t now_ms, size_t *hooks_fired_out, uint64_t *reclaimed_bytes_out);
const char *zcl_mem_pressure_level_name(enum zcl_mem_pressure_level level);
/* Deterministic inspection: number of active registered hooks (0 if NULL or
 * uninitialized). */
size_t zcl_mem_pressure_hook_count(const struct zcl_mem_pressure *mp);
/* Deterministic high-water reset: peak_rss_bytes := last_rss_bytes, no other
 * field changes; returns false (unchanged) if NULL or uninitialized. */
bool zcl_mem_pressure_reset_peak(struct zcl_mem_pressure *mp);
struct json_value;
/* Allocation-free telemetry: out is an initialized JSON_OBJ with has_trimmed
 * (JSON_BOOL) and these preallocated scalar fields: level, elevated_bytes,
 * high_bytes, critical_bytes, hysteresis_bytes, trim_cooldown_ms, last_trim_ms,
 * sample_count, peak_rss_bytes, last_rss_bytes, level_transitions, trim_runs,
 * total_reclaimed_bytes. Each scalar is JSON_INT or an owned JSON_STR whose
 * current length is >=20. Strings receive exactly 20 decimal digits (leading
 * zeroes preserve capacity and all uint64 values); integers refuse values
 * above INT64_MAX. Caller construction/free may allocate; this function does
 * not. Missing/wrong fields or insufficient range return false without writes. */
bool zcl_mem_pressure_dump_json(const struct zcl_mem_pressure *mp, struct json_value *out);
#endif

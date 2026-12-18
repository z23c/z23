/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: allocation-free RSS watchdog with hysteresis and bounded trim hooks.
 */
#include "health/memory_pressure.h"
#include "json/json.h"
#include <string.h>

static uint64_t mem_sat_add(uint64_t a, uint64_t b)
{
    return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

static bool mem_policy_valid(const struct zcl_mem_pressure_policy *p)
{
    if (!p || !p->elevated_bytes || p->elevated_bytes >= p->high_bytes ||
        p->high_bytes >= p->critical_bytes) return false;
    return p->hysteresis_bytes < p->elevated_bytes &&
        p->hysteresis_bytes < p->high_bytes - p->elevated_bytes &&
        p->hysteresis_bytes < p->critical_bytes - p->high_bytes;
}

bool zcl_mem_pressure_init(struct zcl_mem_pressure *mp,
                          const struct zcl_mem_pressure_policy *policy)
{
    if (!mp || !mem_policy_valid(policy)) return false;
    /* Copy first so reinitialization with &mp->policy is supported. */
    struct zcl_mem_pressure_policy saved = *policy;
    *mp = (struct zcl_mem_pressure){ .policy = saved, .initialized = true };
    return true;
}

int zcl_mem_pressure_register_hook(struct zcl_mem_pressure *mp, const char *name,
    enum zcl_mem_pressure_level min_level, zcl_mem_trim_fn fn, void *ctx)
{
    if (!mp || !mp->initialized || !name || !*name || !fn ||
        min_level < ZCL_MEM_PRESSURE_OK || min_level > ZCL_MEM_PRESSURE_CRITICAL)
        return -1;
    for (int i = 0; i < ZCL_MEM_PRESSURE_MAX_HOOKS; i++) {
        if (mp->hooks[i].fn) continue;
        struct zcl_mem_pressure_hook *h = &mp->hooks[i];
        *h = (struct zcl_mem_pressure_hook){ .min_level = min_level, .fn = fn, .ctx = ctx };
        size_t n = 0;
        while (n < sizeof(h->name) - 1 && name[n]) { h->name[n] = name[n]; n++; }
        return i;
    }
    return -1;
}

bool zcl_mem_pressure_unregister_hook(struct zcl_mem_pressure *mp, int slot)
{
    if (!mp || !mp->initialized || slot < 0 || slot >= ZCL_MEM_PRESSURE_MAX_HOOKS)
        return false;
    if (!mp->hooks[slot].fn) return false;
    mp->hooks[slot] = (struct zcl_mem_pressure_hook){0};
    return true;
}

size_t zcl_mem_pressure_hook_count(const struct zcl_mem_pressure *mp)
{
    if (!mp || !mp->initialized) return 0;
    size_t count = 0;
    for (int i = 0; i < ZCL_MEM_PRESSURE_MAX_HOOKS; i++)
        if (mp->hooks[i].fn) count++;
    return count;
}

bool zcl_mem_pressure_reset_peak(struct zcl_mem_pressure *mp)
{
    if (!mp || !mp->initialized) return false;
    mp->peak_rss_bytes = mp->last_rss_bytes;
    return true;
}

static uint64_t mem_threshold(const struct zcl_mem_pressure *mp, int level)
{
    const uint64_t thresholds[] = {0, mp->policy.elevated_bytes,
        mp->policy.high_bytes, mp->policy.critical_bytes};
    return thresholds[level];
}

static enum zcl_mem_pressure_level mem_classify(const struct zcl_mem_pressure *mp,
                                               uint64_t rss)
{
    int level = mp->level;
    /* Subtraction is safe after policy validation and avoids rss+h overflow. */
    while (level > 0 && rss < mem_threshold(mp, level) - mp->policy.hysteresis_bytes)
        level--;
    while (level < ZCL_MEM_PRESSURE_CRITICAL && rss >= mem_threshold(mp, level + 1))
        level++;
    return (enum zcl_mem_pressure_level)level;
}

static bool mem_trim_due(const struct zcl_mem_pressure *mp,
                         enum zcl_mem_pressure_level previous, uint64_t now)
{
    if (mp->level == ZCL_MEM_PRESSURE_OK) return false;
    if (mp->level > previous || !mp->has_trimmed) return true;
    return now >= mp->last_trim_ms && now - mp->last_trim_ms >= mp->policy.trim_cooldown_ms;
}

static void mem_dispatch(struct zcl_mem_pressure *mp, uint64_t now,
                         size_t *fired, uint64_t *reclaimed)
{
    mp->has_trimmed = true;
    mp->last_trim_ms = now;
    mp->trim_runs = mem_sat_add(mp->trim_runs, 1);
    for (int i = 0; i < ZCL_MEM_PRESSURE_MAX_HOOKS; i++) {
        const struct zcl_mem_pressure_hook *h = &mp->hooks[i];
        if (!h->fn || h->min_level > mp->level) continue;
        *reclaimed = mem_sat_add(*reclaimed, h->fn(mp->level, h->ctx));
        (*fired)++;
    }
    mp->total_reclaimed_bytes = mem_sat_add(mp->total_reclaimed_bytes, *reclaimed);
}

enum zcl_mem_pressure_level zcl_mem_pressure_sample(struct zcl_mem_pressure *mp,
    uint64_t rss_bytes, uint64_t now_ms, size_t *hooks_fired_out, uint64_t *reclaimed_bytes_out)
{
    size_t fired = 0;
    uint64_t reclaimed = 0;
    if (hooks_fired_out) *hooks_fired_out = 0;
    if (reclaimed_bytes_out) *reclaimed_bytes_out = 0;
    if (!mp || !mp->initialized) return ZCL_MEM_PRESSURE_OK;
    enum zcl_mem_pressure_level previous = mp->level;
    mp->level = mem_classify(mp, rss_bytes);
    mp->sample_count = mem_sat_add(mp->sample_count, 1);
    mp->last_rss_bytes = rss_bytes;
    if (rss_bytes > mp->peak_rss_bytes) mp->peak_rss_bytes = rss_bytes;
    if (mp->level != previous) mp->level_transitions = mem_sat_add(mp->level_transitions, 1);
    if (mem_trim_due(mp, previous, now_ms)) mem_dispatch(mp, now_ms, &fired, &reclaimed);
    if (hooks_fired_out) *hooks_fired_out = fired;
    if (reclaimed_bytes_out) *reclaimed_bytes_out = reclaimed;
    return mp->level;
}

const char *zcl_mem_pressure_level_name(enum zcl_mem_pressure_level level)
{
    switch (level) {
    case ZCL_MEM_PRESSURE_OK: return "ok";
    case ZCL_MEM_PRESSURE_ELEVATED: return "elevated";
    case ZCL_MEM_PRESSURE_HIGH: return "high";
    case ZCL_MEM_PRESSURE_CRITICAL: return "critical";
    default: return "unknown";
    }
}

struct mem_json_field {
    const char *key;
    uint64_t value;
};

static bool mem_json_has_room(const struct json_value *v, uint64_t value)
{
    if (!v) return false;
    if (v->type == JSON_INT) return value <= INT64_MAX;
    return v->type == JSON_STR && v->val.s && strlen(v->val.s) >= 20;
}

static void mem_json_write(struct json_value *v, uint64_t value)
{
    if (v->type == JSON_INT) {
        v->val.i = (int64_t)value;
        return;
    }
    /* Fixed-width decimal strings retain capacity across successive dumps. */
    v->val.s[20] = '\0';
    for (size_t i = 20; i > 0; i--) {
        v->val.s[i - 1] = (char)('0' + value % 10);
        value /= 10;
    }
}

bool zcl_mem_pressure_dump_json(const struct zcl_mem_pressure *mp, struct json_value *out)
{
    if (!mp || !mp->initialized || !out || out->type != JSON_OBJ) return false;
    const struct mem_json_field fields[] = {
        {"level", (uint64_t)mp->level},
        {"elevated_bytes", mp->policy.elevated_bytes},
        {"high_bytes", mp->policy.high_bytes},
        {"critical_bytes", mp->policy.critical_bytes},
        {"hysteresis_bytes", mp->policy.hysteresis_bytes},
        {"trim_cooldown_ms", mp->policy.trim_cooldown_ms},
        {"last_trim_ms", mp->last_trim_ms},
        {"sample_count", mp->sample_count},
        {"peak_rss_bytes", mp->peak_rss_bytes},
        {"last_rss_bytes", mp->last_rss_bytes},
        {"level_transitions", mp->level_transitions},
        {"trim_runs", mp->trim_runs},
        {"total_reclaimed_bytes", mp->total_reclaimed_bytes},
    };
    const size_t count = sizeof(fields) / sizeof(fields[0]);
    struct json_value *trimmed = json_get_mut(out, "has_trimmed");
    if (!trimmed || trimmed->type != JSON_BOOL) return false;
    for (size_t i = 0; i < count; i++)
        if (!mem_json_has_room(json_get(out, fields[i].key), fields[i].value)) return false;
    for (size_t i = 0; i < count; i++)
        mem_json_write(json_get_mut(out, fields[i].key), fields[i].value);
    trimmed->val.b = mp->has_trimmed;
    return true;
}

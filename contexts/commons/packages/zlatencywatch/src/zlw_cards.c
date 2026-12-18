/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zlatencywatch/zlatencywatch.h"

#include <inttypes.h>
#include <stdio.h>

struct stage_info {
    const char *name, *owner, *budget_key, *drift_key;
    uint64_t budget_us;
};

#define STAGE(name, owner, budget) \
    {name, owner, name ":budget_breach", name ":drift_20pct", budget}

static const struct stage_info stages[ZLW_STAGE_COUNT] = {
    [ZLW_STAGE_REQUEST_ACK] = STAGE("request_ack", "tools/dev", 50000),
    [ZLW_STAGE_PREVIEW] = STAGE("preview", "apps/skycombat", 50000),
    [ZLW_STAGE_CODEGEN] = STAGE("codegen", "tools/dev", 40000000),
    [ZLW_STAGE_COMPILE] = STAGE("compile", "tools/dev", 150000),
    [ZLW_STAGE_LINK] = STAGE("link", "tools/dev", 50000),
    [ZLW_STAGE_DELIVERY] = STAGE("delivery", "tools/dev", 75000),
    [ZLW_STAGE_SHADOW_VERIFY] = STAGE("shadow_verify", "engine/modules/hotswap", 100000),
    [ZLW_STAGE_FRAME_SWAP] = STAGE("frame_swap", "apps/skycombat", 200),
    [ZLW_STAGE_R1_PROOF] = STAGE("r1_proof", "tools/dev", 60000000),
};

static const char *const causes[ZLW_CAUSE_COUNT] = {
    "swap_limit", "frame_p99", "rollback", "budget_breach", "drift_20pct",
};

static const char *const frame_keys[ZLW_CAUSE_BUDGET] = {
    "frame_swap:swap_limit", "frame_swap:frame_p99", "frame_swap:rollback",
};

static const char *const severities[] = {
    "P0_FRAME_DROP", "P1_BUDGET_BREACH", "P2_DRIFT_20PCT",
};

static const char reproducer[] = "./zlatencywatch-demo --replay < receipts.jsonl";

uint64_t zlw_stage_budget_us(enum zlw_stage stage)
{
    return (unsigned)stage < ZLW_STAGE_COUNT ? stages[stage].budget_us : 0;
}

static struct zlw_work_card card_for(enum zlw_stage stage, enum zlw_cause cause,
                                     uint64_t observed, uint64_t baseline,
                                     uint64_t trigger)
{
    const struct stage_info *info = &stages[stage];
    struct zlw_work_card card = {
        .stage = stage, .cause = cause,
        .observed_p95_us = observed, .baseline_p95_us = baseline,
        .trigger_value = trigger, .regression_ratio = {observed, baseline},
        .stage_name = info->name, .cause_code = causes[cause],
        .owner = info->owner, .reproducer = reproducer,
    };
    switch (cause) {
    case ZLW_CAUSE_BUDGET:
        card.severity = ZLW_P1_BUDGET_BREACH;
        card.dedup_key = info->budget_key;
        break;
    case ZLW_CAUSE_DRIFT:
        card.severity = ZLW_P2_DRIFT_20PCT;
        card.dedup_key = info->drift_key;
        break;
    default:
        card.severity = ZLW_P0_FRAME_DROP;
        card.dedup_key = frame_keys[cause];
        break;
    }
    return card;
}

enum condition { HEALTHY, HOLD, RED };

static void observe(struct zlw_alarm *alarm, struct zlw_config config,
                    enum condition condition, uint16_t required,
                    struct zlw_work_card card)
{
    if (alarm->cooldown)
        --alarm->cooldown;
    if (condition != RED) {
        alarm->red = 0;
        if (condition == HOLD)
            alarm->recovery = 0;
        else if (alarm->active && ++alarm->recovery >= config.recovery_samples) {
            alarm->active = false;
            alarm->recovery = 0;
        }
        return;
    }
    alarm->recovery = 0;
    if (alarm->red < required)
        ++alarm->red;
    if (alarm->active || alarm->cooldown || alarm->pending || alarm->red < required)
        return;
    alarm->active = true;
    alarm->pending = true;
    alarm->cooldown = config.cooldown_samples;
    alarm->card = card;
}

/* Integer comparison against 1.20 * baseline, with no overflowing products. */
static bool drifted(uint64_t value, uint64_t baseline)
{
    return value > baseline && value - baseline > baseline / 5u;
}

bool zlw_update_stage_cards(struct zlw_watch *watch, enum zlw_stage stage,
                            uint64_t value, uint64_t current, uint64_t baseline,
                            bool baseline_ready)
{
    uint64_t budget = stages[stage].budget_us;
    bool over_budget = current > budget;
    bool drift = baseline_ready && drifted(current, baseline);
    if (stage != ZLW_STAGE_FRAME_SWAP)
        observe(&watch->budget[stage], watch->config, over_budget ? RED : HEALTHY,
                1, card_for(stage, ZLW_CAUSE_BUDGET, current, baseline, current));
    observe(&watch->drift[stage], watch->config, drift ? RED : HEALTHY,
            watch->config.min_samples,
            card_for(stage, ZLW_CAUSE_DRIFT, current, baseline, current));
    return !over_budget && !drift && value <= budget &&
           (!baseline_ready || !drifted(value, baseline));
}

static void observe_frame(struct zlw_watch *watch, enum zlw_cause cause,
                          enum condition condition, uint64_t current,
                          uint64_t baseline, uint64_t value)
{
    observe(&watch->frame[cause], watch->config, condition, 1,
            card_for(ZLW_STAGE_FRAME_SWAP, cause, current, baseline, value));
}

void zlw_update_frame_cards(struct zlw_watch *watch, const struct zlw_sample *sample,
                             uint64_t current, uint64_t baseline)
{
    if (sample->present & (1u << ZLW_STAGE_FRAME_SWAP)) {
        uint64_t swap = sample->stage_us[ZLW_STAGE_FRAME_SWAP];
        uint64_t limit = stages[ZLW_STAGE_FRAME_SWAP].budget_us;
        enum condition health = HEALTHY;
        if (swap > limit)
            health = RED;
        else if (current > limit)
            health = HOLD;
        observe_frame(watch, ZLW_CAUSE_SWAP_LIMIT, health, current, baseline, swap);
    }
    if (sample->present & ZLW_HAS_FRAME_P99)
        observe_frame(watch, ZLW_CAUSE_FRAME_P99,
                      sample->frame_p99_us > 25000u ? RED : HEALTHY,
                      current, baseline, sample->frame_p99_us);
    if (sample->present & ZLW_HAS_ROLLBACK_COUNT)
        observe_frame(watch, ZLW_CAUSE_ROLLBACK,
                      sample->rollback_count ? RED : HEALTHY,
                      current, baseline, sample->rollback_count);
}

static size_t drain(struct zlw_alarm *alarms, size_t count,
                    struct zlw_work_card *out, size_t capacity)
{
    size_t emitted = 0;
    for (size_t i = 0; i < count && emitted < capacity; ++i) {
        if (!alarms[i].pending)
            continue;
        out[emitted++] = alarms[i].card;
        alarms[i].pending = false;
    }
    return emitted;
}

size_t zlw_emit_work_cards(struct zlw_watch *watch, struct zlw_work_card *out,
                           size_t capacity)
{
    if (!watch || !watch->config.window || !out || !capacity)
        return 0;
    size_t n = drain(watch->frame, ZLW_CAUSE_BUDGET, out, capacity);
    n += drain(watch->budget, ZLW_STAGE_COUNT, out + n, capacity - n);
    return n + drain(watch->drift, ZLW_STAGE_COUNT, out + n, capacity - n);
}

/* Compute each decimal digit by modular addition so even UINT64_MAX fits. */
static uint32_t ratio_fraction(uint64_t remainder, uint64_t divisor)
{
    uint32_t fraction = 0;
    for (unsigned i = 0; i < 6; ++i) {
        uint64_t step = remainder;
        uint64_t gap = divisor - step;
        unsigned digit = 0;
        remainder = 0;
        for (unsigned j = 0; j < 10; ++j) {
            if (remainder >= gap) {
                remainder -= gap;
                ++digit;
            } else {
                remainder += step;
            }
        }
        fraction = fraction * 10u + digit;
    }
    return fraction;
}

size_t zlw_format_work_card(const struct zlw_work_card *card, char *out,
                            size_t capacity)
{
    if (!out || !capacity)
        return 0;
    out[0] = '\0';
    if (!card || (unsigned)card->stage >= ZLW_STAGE_COUNT ||
        (unsigned)card->cause >= ZLW_CAUSE_COUNT ||
        (card->cause < ZLW_CAUSE_BUDGET && card->stage != ZLW_STAGE_FRAME_SWAP))
        return 0;
    struct zlw_work_card c = card_for(card->stage, card->cause,
                                     card->observed_p95_us, card->baseline_p95_us,
                                     card->trigger_value);
    char ratio[32] = "null";
    uint64_t divisor = c.regression_ratio.denominator;
    uint64_t value = c.regression_ratio.numerator;
    if (divisor)
        (void)snprintf(ratio, sizeof ratio, "%" PRIu64 ".%06" PRIu32,
                       value / divisor, ratio_fraction(value % divisor, divisor));
    int n = snprintf(out, capacity,
        "{\"schema\":\"zcl.latency_work_card.v1\",\"dedup_key\":\"%s\","
        "\"severity\":\"%s\",\"stage\":\"%s\",\"cause_code\":\"%s\","
        "\"baseline_p95_us\":%" PRIu64 ",\"observed_p95_us\":%" PRIu64 ","
        "\"regression_ratio\":%s,\"trigger_value\":%" PRIu64 ","
        "\"suggested_owner\":\"%s\",\"reproducer\":\"%s\"}",
        c.dedup_key, severities[c.severity], c.stage_name, c.cause_code,
        c.baseline_p95_us, c.observed_p95_us, ratio, c.trigger_value,
        c.owner, c.reproducer);
    if (n < 0 || (size_t)n >= capacity) {
        out[0] = '\0';
        return 0;
    }
    return (size_t)n;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsd_internal.h"

uint32_t zsimdetail_stride(zsd_tier tier)
{
    static const uint32_t strides[ZSD_TIER_COUNT] = {1, 2, 4, 12, 0};

    return tier >= ZSD_HERO_60HZ && tier <= ZSD_DORMANT_STAT
               ? strides[tier]
               : 0;
}

static double salience(uint32_t flags)
{
    double value = 0.0;

    if (flags & ZSD_INTERACTING) value = 0.35;
    if (flags & ZSD_QUEST) value = 0.50;
    if (flags & ZSD_COMBAT) value = 0.70;
    return value;
}

double zsd_importance(const zsd_record *record, zcell_vec3 camera,
                      const zsd_config *config)
{
    double distance = zsd_distance(record->desc.position, camera);
    double speed = hypot(hypot(record->desc.velocity.x,
                               record->desc.velocity.y),
                         record->desc.velocity.z);
    if (!isfinite(distance) || !isfinite(speed)) return NAN;

    double score = 1.0 / (1.0 + distance / config->reference_distance_m);
    score += 0.45 * speed / (speed + config->reference_speed_mps);
    score += salience(record->desc.flags);
    if (record->desc.flags & ZSD_VISIBLE) score += 0.30;
    if (record->desc.flags & ZSD_ACTIVE_COLLISION) score += 0.30;
    return score;
}

static zsd_tier classify(double score, double pressure_bias, double margin)
{
    static const double limits[ZSD_TIER_COUNT - 1] = {
        1.15, 0.80, 0.43, 0.16
    };

    for (unsigned i = 0; i < ZSD_TIER_COUNT - 1; ++i) {
        if (score >= limits[i] + pressure_bias + margin)
            return (zsd_tier)i;
    }
    return ZSD_DORMANT_STAT;
}

zsd_tier zsd_natural_tier(const zsd_record *record, double score)
{
    return zsd_pinned(record) ? ZSD_HERO_60HZ : classify(score, 0.0, 0.0);
}

static zsd_tier pressure_cap(zsd_subsystem kind, unsigned npc_hz)
{
    if (kind != ZSD_NPC || npc_hz >= 60) return ZSD_HERO_60HZ;
    if (npc_hz >= 30) return ZSD_HIGH_30HZ;
    if (npc_hz >= 10) return ZSD_MEDIUM_15HZ;
    return ZSD_LOW_5HZ;
}

zsd_tier zsd_target_tier(const zsd_record *record, double score,
                         const zss_shed_plan *plan,
                         const zsd_config *config)
{
    if (zsd_pinned(record)) return ZSD_HERO_60HZ;
    double bias = 0.12 * (double)plan->distant_lod_bias;
    zsd_tier neutral = classify(score, bias, 0.0);
    zsd_tier target = neutral;
    if (neutral < record->tier)
        target = classify(score, bias, config->hysteresis);
    else if (neutral > record->tier)
        target = classify(score, bias, -config->hysteresis);

    zsd_tier cap = pressure_cap(record->desc.kind, plan->npc_hz);
    return target < cap ? cap : target;
}

bool zsd_due(const zsd_record *record, const zsd_assignment *assignment,
             uint64_t tick_no, uint32_t max_skip_ticks,
             bool *starvation_due)
{
    uint32_t stride = zsimdetail_stride(assignment->tier);
    bool starving = stride && record->skip_ticks >= max_skip_ticks - 1;
    bool phase_due = stride && tick_no % stride == assignment->phase;

    if (starvation_due) *starvation_due = starving && !phase_due;
    return phase_due || starving;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static int zi_better(const struct zi_candidate *a, const struct zi_candidate *b)
{
    if (a->score_milli != b->score_milli) return a->score_milli > b->score_milli;
    if (a->target_index != b->target_index) return a->target_index < b->target_index;
    return a->affordance_index < b->affordance_index;
}

static void zi_insert(struct zi_candidate *out, uint32_t cap, uint32_t *count, const struct zi_candidate *item)
{
    uint32_t n;
    uint32_t i = 0;
    uint32_t limit;
    uint32_t end;
    if (cap == 0) return;
    n = *count;
    limit = n < cap ? n : cap;
    while (i < limit && !zi_better(item, &out[i])) i++;
    if (i == cap) return;
    end = n < cap ? n : cap - 1u;
    while (end > i) {
        out[end] = out[end - 1u];
        end--;
    }
    out[i] = *item;
    if (n < cap) *count = n + 1u;
}

static struct zi_candidate zi_candidate_make(const struct zi_target *target, uint32_t index,
                                             uint32_t affordance, const struct zi_actor *actor,
                                             float distance)
{
    struct zi_candidate item;
    const struct zi_affordance *aff = &target->aff[affordance].desc;
    memset(&item, 0, sizeof item);
    item.target = target->handle;
    item.target_index = index;
    item.affordance_index = (uint16_t)affordance;
    item.verb = aff->verb;
    item.distance = distance;
    item.score_milli = zi_score(actor, target->point, aff->priority);
    item.score = (float)item.score_milli / 1000.f;
    return item;
}

enum zi_err zi_query_focus(const struct zi_registry *reg, const struct zi_actor *actor,
                           struct zi_candidate *out, uint32_t cap, uint32_t *out_count)
{
    uint32_t target_index;
    if (zi_reg_live(reg) != ZI_OK || !actor || !out_count) return ZI_ERR_ARG;
    if (cap > 0 && !out) return ZI_ERR_ARG;
    if (zi_actor_ok(actor) != ZI_OK) return ZI_ERR_ARG;
    if (zi_gaze_unit(actor->gaze_dir, NULL) != ZI_OK) return ZI_ERR_ARG;
    *out_count = 0;
    for (target_index = 0; target_index < reg->target_count; target_index++) {
        const struct zi_target *target = &reg->targets[target_index];
        uint32_t affordance;
        if (!target->live) continue;
        for (affordance = 0; affordance < target->affordance_count; affordance++) {
            float distance = 0.f;
            struct zi_candidate item;
            if (zi_gate(reg, actor, target, affordance, ZI_GATE_BEGIN, &distance) != ZI_OK)
                continue;
            item = zi_candidate_make(target, target_index, affordance, actor, distance);
            zi_insert(out, cap, out_count, &item);
        }
    }
    return ZI_OK;
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Deactivates links stretched past a strain ratio. */
#include "zcloth_internal.h"

void zcl__tear_pass(Cloth *c, float threshold, uint8_t *torn_flags,
                    struct zcl_tear_report *report)
{
    uint32_t total = 0;
    for (uint32_t i = 0; i < c->constraint_count; ++i) {
        const struct zcl_dist_constraint *d = &c->constraints[i];
        double l = length(sub(wide(c->pos[d->b]), wide(c->pos[d->a])));
        if (!torn_flags[i] && d->rest_len > 0 && l > (double)d->rest_len*threshold) {
            torn_flags[i] = 1;
            double stretch = l-d->rest_len;
            if (report) {
                ++report->torn_now;
                if (d->compliance > 0)
                    report->released_energy_j += 0.5*stretch*stretch/d->compliance;
            }
        }
        total += torn_flags[i] != 0;
    }
    if (report)
        report->torn_total = total;
}

bool zcl_cloth_tear_links(Cloth *c, float threshold, uint8_t *torn_flags,
                          struct zcl_tear_report *report)
{
    if (!isfinite(threshold) || threshold <= 1 || !zcl__cloth_valid(c) ||
        (c->constraint_count && !torn_flags))
        return false;
    if (report)
        *report = (struct zcl_tear_report){0};
    zcl__tear_pass(c, threshold, torn_flags, report);
    return true;
}

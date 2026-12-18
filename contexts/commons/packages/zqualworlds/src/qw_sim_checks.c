// SPDX-License-Identifier: Apache-2.0
#include "zqw_internal.h"

static bool valid(const struct zqw_frame *f)
{
    if (!(f->dt_s > 0 && f->dt_s <= 10 && f->contact_weight >= 0 &&
          f->contact_weight <= 1 && f->frame_us > 0)) return false;
    for (int k = 0; k < 3; ++k) {
        if (!zqw_bounded(f->foot_m[k]) || !zqw_bounded(f->origin_m[k]) ||
            !zqw_bounded(f->velocity_mps[k]) || !zqw_bounded(f->box_min_m[k]) ||
            !zqw_bounded(f->box_max_m[k]) || f->box_min_m[k] > f->box_max_m[k])
            return false;
    }
    return true;
}

// Clip the closed step interval against all three collision slabs.
static bool swept(const struct zqw_frame *f)
{
    double enter = 0, leave = f->dt_s;
    for (int k = 0; k < 3; ++k) {
        double lo = f->box_min_m[k] - f->origin_m[k];
        double hi = f->box_max_m[k] - f->origin_m[k];
        double v = f->velocity_mps[k];
        if (v < 0) {
            double tmp = lo;
            lo = -hi;
            hi = -tmp;
            v = -v;
        }
        if (lo > v * leave || hi < v * enter) return false;
        if (lo > v * enter) enter = lo/v;
        if (hi < v * leave) leave = hi/v;
    }
    return true;
}

static void resources(const struct zqw_frame *frames, struct zqw_resources b,
                      struct zqw_report *r)
{
    struct zqw_resources *p = &r->peak;
    uint32_t sorted[ZQW_FRAMES];
    for (int i = 0; i < ZQW_FRAMES; ++i) {
        const struct zqw_frame *f = frames + i;
        if (f->wait_us > p->wait_us) p->wait_us = f->wait_us;
        if (f->ram_mib > p->ram_mib) p->ram_mib = f->ram_mib;
        if (f->vram_mib > p->vram_mib) p->vram_mib = f->vram_mib;
        int j = i;
        while (j && sorted[j-1] > f->frame_us) {
            sorted[j] = sorted[j-1];
            --j;
        }
        sorted[j] = f->frame_us;
    }
    p->p95_us = sorted[94];
    p->p99_us = sorted[98];
    if (p->wait_us > b.wait_us || p->ram_mib > b.ram_mib || p->vram_mib > b.vram_mib ||
        p->p95_us > b.p95_us || p->p99_us > b.p99_us) r->faults |= ZQW_STALL;
}

bool zqw_sim(const struct zqw_frame *frames, struct zqw_resources budget,
             struct zqw_report *r)
{
    const double *plant = NULL;
    for (int i = 0; i < ZQW_FRAMES; ++i) {
        const struct zqw_frame *f = frames + i;
        if (!valid(f)) return false;
        if (!f->hit && swept(f)) ++r->missed_contacts;
        if (f->contact_weight <= 0.9) {
            plant = NULL;
            continue;
        }
        if (!plant) plant = f->foot_m;
        double slip = zqw_length(f->foot_m[0]-plant[0], f->foot_m[2]-plant[2]);
        if (slip > r->slide_m) r->slide_m = slip;
    }
    if (r->slide_m > 0.02) r->faults |= ZQW_SLIDE;
    if (r->missed_contacts) r->faults |= ZQW_TUNNEL;
    resources(frames, budget, r);
    return true;
}

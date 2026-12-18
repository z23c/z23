// SPDX-License-Identifier: Apache-2.0
#include "zqw_internal.h"
#include <math.h>
#include <string.h>

bool zqw_bounded(double value)
{
    return fabs(value) <= 1e9;
}

// Normalize before iteration to keep the squared argument in [1,2].
double zqw_length(double x, double y)
{
    double scale = fabs(x) > fabs(y) ? fabs(x) : fabs(y);
    if (!scale) return 0;
    x /= scale;
    y /= scale;
    double square = x*x + y*y, root = 1;
    for (int k = 0; k < 6; ++k) root = (root + square/root) * 0.5;
    return scale * root;
}

bool zqw_fixture(enum zqw_world world, struct zqw_frame *frames, size_t count)
{
    struct zqw_profile p;
    if (!frames || count != ZQW_FRAMES || !zqw_describe(world, &p)) return false;
    for (unsigned i = 0; i < count; ++i) {
        struct zqw_pose pose;
        if (!zqw_camera(world, i, &pose)) return false;
        const double *target = p.layout[2].pos;
        double offset = pose.pos[2] - target[2];
        double light = 1 + pose.throttle + 1 / (1 + offset*offset);
        frames[i] = (struct zqw_frame){
            .before_hdr = light, .after_hdr = light + 0.01,
            .near_m = 0.1, .far_m = 20000, .distance_m = 20 + pose.pos[2],
            .gap_m = 0.01, .reversed = true,
            .centroid_px = {320 + 100*pose.steer, 240 + pose.pitch},
            .silhouette_error_px = 0.25 * pose.throttle,
            .disoccluded = i % 5 == 0, .resolved_hdr = light, .truth_hdr = light,
            .contact_weight = i % 10 ? 1 : 0, .foot_m = {0,0,i/10},
            .dt_s = 0.01, .origin_m = {target[0],target[1],target[2]-1}, .velocity_mps = {0,0,200},
            .box_min_m = {target[0]-1,target[1]-1,target[2]},
            .box_max_m = {target[0]+1,target[1]+1,target[2]+0.001}, .hit = true,
            .wait_us = pose.action ? 2000 : 500+i, .ram_mib = p.budget.ram_mib/2,
            .vram_mib = p.budget.vram_mib/2, .frame_us = 9000+i
        };
    }
    return true;
}

// Non-cryptographic replay checksum over logical values, excluding padding.
static uint64_t mix(uint64_t state, double value)
{
    uint64_t word;
    static_assert(sizeof word == sizeof value);
    memcpy(&word, &value, sizeof word);
    state ^= word;
    state = (state << 17) | (state >> 47);
    return state * UINT64_C(1099511628211);
}

static uint64_t trace(uint64_t h, const struct zqw_pose *p, const struct zqw_frame *f)
{
    for (int k = 0; k < 3; ++k) {
        h = mix(mix(mix(h, p->pos[k]), p->forward[k]), p->up[k]);
        h = mix(mix(mix(h, f->foot_m[k]), f->origin_m[k]), f->velocity_mps[k]);
        h = mix(mix(h, f->box_min_m[k]), f->box_max_m[k]);
    }
    const double values[] = {
        p->fov_rad, p->throttle, p->steer, p->pitch, p->action,
        f->before_hdr, f->after_hdr, f->near_m, f->far_m, f->distance_m, f->gap_m,
        f->reversed, f->centroid_px[0], f->centroid_px[1], f->silhouette_error_px,
        f->disoccluded, f->resolved_hdr, f->truth_hdr, f->contact_weight, f->dt_s,
        f->hit, f->wait_us, f->ram_mib, f->vram_mib, f->frame_us
    };
    for (size_t k = 0; k < sizeof values / sizeof *values; ++k) h = mix(h, values[k]);
    return h;
}

static uint64_t checksum(enum zqw_world world, const struct zqw_frame *frames,
                         const struct zqw_report *r)
{
    uint64_t h = mix(UINT64_C(14695981039346656037), world);
    struct zqw_profile p;
    zqw_describe(world, &p);
    for (int i = 0; i < ZQW_OBJECTS; ++i) {
        for (int k = 0; k < 3; ++k) h = mix(h, p.layout[i].pos[k]);
        for (const char *s = p.layout[i].feature; *s; ++s) h = mix(h, *s);
    }
    h = mix(mix(mix(h, p.budget.wait_us), p.budget.ram_mib), p.budget.vram_mib);
    h = mix(mix(h, p.budget.p95_us), p.budget.p99_us);
    for (int i = 0; i < ZQW_FRAMES; ++i) {
        struct zqw_pose pose;
        zqw_camera(world, i, &pose);
        h = trace(h, &pose, frames+i);
    }
    const double values[] = {
        r->faults, r->seam_hdr, r->linear_ulps, r->reversed_ulps, r->jitter_px,
        r->pop_px, r->leak_hdr, r->slide_m, r->missed_contacts, r->peak.wait_us,
        r->peak.ram_mib, r->peak.vram_mib, r->peak.p95_us, r->peak.p99_us
    };
    for (size_t k = 0; k < sizeof values / sizeof *values; ++k) h = mix(h, values[k]);
    return h;
}

bool zqw_evaluate(enum zqw_world world, const struct zqw_frame *frames,
                  size_t count, struct zqw_report *out)
{
    struct zqw_profile p;
    if (!frames || !out || count != ZQW_FRAMES || !zqw_describe(world, &p)) return false;
    uintptr_t a = (uintptr_t)frames, b = (uintptr_t)out;
    if (a <= b ? b-a < count * sizeof *frames : a-b < sizeof *out) return false;
    struct zqw_report r = {0};
    if (!zqw_render(frames, &r) || !zqw_sim(frames, p.budget, &r)) return false;
    r.digest = checksum(world, frames, &r);
    *out = r;
    return true;
}

bool zqw_run(enum zqw_world world, struct zqw_report *out)
{
    struct zqw_frame frames[ZQW_FRAMES];
    return out && zqw_fixture(world, frames, ZQW_FRAMES) &&
           zqw_evaluate(world, frames, ZQW_FRAMES, out);
}

uint64_t zqw_digest(const struct zqw_report *report)
{
    return report ? report->digest : 0;
}

// SPDX-License-Identifier: Apache-2.0
#include "zqualworlds/zqualworlds.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const uint64_t golden[ZQW_WORLD_COUNT] = {
    UINT64_C(0xae86df7a33bca35a), UINT64_C(0x2752b159a1572a15),
    UINT64_C(0x58de1db533c09590), UINT64_C(0x8764b8ca7cd0cc80),
    UINT64_C(0x8b7693a5bd5db992), UINT64_C(0x2483da7477089124)
};

static void baseline(enum zqw_world w)
{
    struct zqw_report a, b;
    struct zqw_profile p;
    assert(zqw_describe(w, &p));
    assert(zqw_run(w, &a));
    assert(zqw_run(w, &b));
    assert(!a.faults && !b.faults);
    assert(zqw_digest(&a) == golden[w]);
    assert(zqw_digest(&b) == golden[w]);
    assert(a.peak.p95_us == 9094 && a.peak.p99_us == 9098);
    unsigned actions = 0;
    struct zqw_pose pose;
    assert(zqw_camera(w, UINT64_MAX, &pose));
    for (unsigned i = 0; i < ZQW_FRAMES; ++i) {
        assert(zqw_camera(w, i, &pose));
        double x = pose.forward[0], z = pose.forward[2];
        assert(fabs(x*x + z*z - 1) < 1e-12);
        assert(pose.up[1] == 1 && pose.forward[1] == 0);
        assert(pose.fov_rad == p.fov_rad);
        actions += pose.action;
    }
    assert(actions == 1);
    assert(pose.pos[2] == p.end[2]);
}

// Throttle must have no corner at the turnaround (tick 99) or the wrap (198 to 0).
static void throttle_smooth(enum zqw_world w)
{
    struct zqw_pose a, b, c;
    for (unsigned i = 1; i <= 198; ++i) {
        assert(zqw_camera(w, i - 1, &a));
        assert(zqw_camera(w, i, &b));
        assert(zqw_camera(w, i + 1, &c));
        assert(fabs(a.throttle - 2*b.throttle + c.throttle) < 0.005);
    }
}

static void inject(struct zqw_frame *f, unsigned fault)
{
    switch (fault) {
    case ZQW_DOORWAY: f->after_hdr += 0.2; break;
    case ZQW_DEPTH: f->gap_m = 1e-12; break;
    case ZQW_REFLECTION: f->centroid_px[1] += 2; break;
    case ZQW_LOD: f->silhouette_error_px += 2; break;
    case ZQW_GHOST: f->resolved_hdr += 0.2; break;
    case ZQW_SLIDE: f->foot_m[0] = 0.021; break;
    case ZQW_TUNNEL: f->hit = false; break;
    case ZQW_STALL: f->wait_us = 8001; break;
    default: assert(false);
    }
}

static void faults(enum zqw_world w)
{
    struct zqw_frame frames[ZQW_FRAMES];
    struct zqw_report r;
    for (unsigned bit = 1; bit <= ZQW_STALL; bit <<= 1) {
        assert(zqw_fixture(w, frames, ZQW_FRAMES));
        inject(&frames[55], bit);
        assert(zqw_evaluate(w, frames, ZQW_FRAMES, &r));
        assert(r.faults == bit);
        assert(zqw_digest(&r) != golden[w]);
    }
}

static struct zqw_report evaluate(struct zqw_frame *frames, unsigned expected)
{
    struct zqw_report r;
    assert(zqw_evaluate(ZQW_HOUSE, frames, ZQW_FRAMES, &r));
    if (r.faults != expected) fprintf(stderr, "expected %u, observed %u\n", expected, r.faults);
    assert(r.faults == expected);
    return r;
}

static void geometry(void)
{
    struct zqw_frame frames[ZQW_FRAMES];
    assert(zqw_fixture(ZQW_HOUSE, frames, ZQW_FRAMES));
    struct zqw_frame *f = frames+55;
    f->distance_m = 10;
    f->gap_m = 0.000001;
    f->reversed = false;
    struct zqw_report r = evaluate(frames, ZQW_DEPTH);
    assert(r.linear_ulps < 1 && r.reversed_ulps > 1);
    f->reversed = true;
    f->hit = false;
    f->origin_m[0] = 2;
    evaluate(frames, 0);
    f->origin_m[0] = 1;
    f->origin_m[2] = 5;
    f->velocity_mps[2] = -200;
    assert(evaluate(frames, ZQW_TUNNEL).missed_contacts == 1);
    f->hit = true;
    f->foot_m[0] = 0.02;
    f->foot_m[1] = 1;
    f->disoccluded = false;
    f->resolved_hdr += 1;
    evaluate(frames, 0);
    f->contact_weight = 0.9;
    f->foot_m[0] = 1;
    evaluate(frames, 0);
}

static void budgets(void)
{
    struct zqw_frame frames[ZQW_FRAMES];
    assert(zqw_fixture(ZQW_HOUSE, frames, ZQW_FRAMES));
    frames[0].wait_us = 8000;
    frames[0].frame_us = 30000;
    evaluate(frames, 0);
    frames[1].frame_us = 30000;
    assert(evaluate(frames, ZQW_STALL).peak.p99_us == 30000);
    for (int i = 0; i < 6; ++i) frames[i].frame_us = 17000;
    assert(evaluate(frames, ZQW_STALL).peak.p95_us == 17000);
    assert(zqw_fixture(ZQW_HOUSE, frames, ZQW_FRAMES));
    frames[0].ram_mib = 4097;
    evaluate(frames, ZQW_STALL);
    frames[0].ram_mib = 4096;
    frames[0].vram_mib = 2049;
    evaluate(frames, ZQW_STALL);
}

static void invalid(void)
{
    struct zqw_frame frames[ZQW_FRAMES];
    struct zqw_report r = {.faults = 123};
    assert(!zqw_run(ZQW_WORLD_COUNT, &r));
    assert(!zqw_run((enum zqw_world)-1, &r));
    assert(zqw_fixture(ZQW_HOUSE, frames, ZQW_FRAMES));
    assert(!zqw_evaluate(ZQW_HOUSE, frames, 99, &r));
    assert(!zqw_evaluate(ZQW_HOUSE, frames, ZQW_FRAMES, (void *)(frames+99)));
    assert(!zqw_evaluate(ZQW_HOUSE, NULL, ZQW_FRAMES, &r));
    double *fields[] = {&frames[0].velocity_mps[1], &frames[99].gap_m,
                        &frames[1].resolved_hdr, &frames[2].dt_s, &frames[3].foot_m[2]};
    for (size_t i = 0; i < sizeof fields / sizeof *fields; ++i) {
        double saved = *fields[i];
        *fields[i] = NAN;
        assert(!zqw_evaluate(ZQW_HOUSE, frames, ZQW_FRAMES, &r));
        *fields[i] = INFINITY;
        assert(!zqw_evaluate(ZQW_HOUSE, frames, ZQW_FRAMES, &r));
        *fields[i] = saved;
    }
    frames[0].dt_s = 0;
    assert(!zqw_evaluate(ZQW_HOUSE, frames, ZQW_FRAMES, &r));
    assert(r.faults == 123);
}

static uint64_t live_digest_fold(uint64_t hash, uint64_t digest)
{
    for (int i = 0; i < 8; ++i) {
        hash ^= digest & UINT64_C(255);
        hash *= UINT64_C(1099511628211);
        digest >>= 8;
    }
    return hash;
}

static void live_baselines(void)
{
    struct zqw_live_sample samples[ZQW_PLAYABLE_FRAMES], last = {0};
    uint64_t hash = UINT64_C(14695981039346656037);
    for (int w = ZQW_HOUSE; w < ZQW_WORLD_COUNT; ++w) {
        struct zqw_live_report a, b;
        struct zqw_live_budget budget;
        assert(zqw_live_budget_for_world(w, &budget));
        assert(budget.p95_us <= 16700 && budget.p99_us <= 25000);
        assert(budget.max_stationary_ratio == .25);
        assert(zqw_run_playable_world(w, &a));
        assert(a.passed && a.fault_mask == 0);
        assert(a.total_travel_m > 0 && a.stationary_ratio < .25);
        assert(a.p95_us <= 16700 && a.p99_us <= 25000);
        assert(a.peak_streaming_wait_us > 0 && a.peak_visible_instances > 0);
        if (w == ZQW_HOUSE) {
            assert(a.worst_seam_hdr > 0 && a.worst_leak_hdr > 0);
            assert(a.worst_penetration_m > 0 && a.worst_foot_slide_m > 0);
        }
        assert(zqw_run_playable_world(w, &b) && a.digest == b.digest);
        assert(zqw_playable_fixture(w, samples, ZQW_PLAYABLE_FRAMES));
        assert(zqw_evaluate_live(w, samples, ZQW_PLAYABLE_FRAMES, &budget, &b));
        assert(a.digest == b.digest);
        if (w != ZQW_HOUSE) {
            assert(samples[0].tick == last.tick + 1);
            assert(samples[0].pos[2] == last.pos[2] + samples[0].velocity_mps[2] / 16);
            assert(samples[0].pos[2] > last.pos[2]);
        }
        last = samples[ZQW_PLAYABLE_FRAMES - 1];
        hash = live_digest_fold(hash, a.digest);
    }
    assert(!last.grounded && last.pos[1] > 10 && last.velocity_mps[1] > 0);
    assert(hash == UINT64_C(0x86a9f84217b88046));
    printf("PASS continuous playable route digest=%016" PRIx64 "\n", hash);
}

static void live_trace(struct zqw_live_sample samples[100])
{
    for (unsigned i = 0; i < 100; ++i) {
        samples[i] = (struct zqw_live_sample){
            .tick = i, .pos = {0, 0, i * .25}, .velocity_mps = {0, 0, 4},
            .grounded = true, .cpu_us = i, .gpu_us = 99 - i,
            .ram_mib = 100 + i, .vram_mib = 25 + i,
            .resident_instances = 20 + i, .visible_instances = 12 + i
        };
    }
}

static void live_metrics(void)
{
    struct zqw_live_sample samples[100];
    struct zqw_live_budget b;
    struct zqw_live_report r;
    live_trace(samples);
    assert(zqw_live_budget_for_world(ZQW_HOUSE, &b));
    assert(zqw_evaluate_live(ZQW_HOUSE, samples, 100, &b, &r) && r.passed);
    assert(r.cpu_p50_us == 49 && r.cpu_p95_us == 94 && r.cpu_p99_us == 98);
    assert(r.gpu_p50_us == 49 && r.gpu_p95_us == 94 && r.gpu_p99_us == 98);
    assert(r.p50_us == 74 && r.p95_us == 97 && r.p99_us == 99);
    assert(r.total_travel_m == 24.75 && r.stationary_ratio == 0);
    assert(r.peak_ram_mib == 199 && r.peak_vram_mib == 124);
    assert(r.peak_resident_instances == 119 && r.peak_visible_instances == 111);
    const uint64_t digest = r.digest;
    samples[0].tick += UINT64_C(1) << 63;
    assert(zqw_evaluate_live(ZQW_HOUSE, samples, 100, &b, &r) && digest != r.digest);
}

static void live_inject(struct zqw_live_sample *s, const struct zqw_live_budget *b, unsigned bit)
{
    switch (bit) {
    case ZQW_LIVE_PENETRATION: s->collision_penetration_m = 1; break;
    case ZQW_LIVE_FOOT_SLIDE: s->foot_contact_err_m = 1; break;
    case ZQW_LIVE_SEAM: s->doorway_seam_hdr = 1; break;
    case ZQW_LIVE_REFLECTION: s->reflection_leak_hdr = 1; break;
    case ZQW_LIVE_LOD: s->lod_pop_px = 2; break;
    case ZQW_LIVE_FRAME_TIME: s->cpu_us = 30000; break;
    case ZQW_LIVE_STREAMING: s->streaming_wait_us = b->max_streaming_wait_us + 1; break;
    case ZQW_LIVE_MISSING_COLLISION: s->missing_collision_tiles = 1; break;
    case ZQW_LIVE_RAM: s->ram_mib = b->max_ram_mib + 1; break;
    case ZQW_LIVE_VRAM: s->vram_mib = b->max_vram_mib + 1; break;
    default: assert(false);
    }
}

static void live_faults(void)
{
    struct zqw_live_sample samples[100];
    struct zqw_live_budget b;
    struct zqw_live_report r;
    assert(zqw_live_budget_for_world(ZQW_HOUSE, &b));
    live_trace(samples);
    for (size_t i = 0; i < 100; ++i) samples[i].pos[2] = 0;
    assert(zqw_evaluate_live(ZQW_HOUSE, samples, 99, &b, &r));
    assert(!r.passed && r.fault_mask == ZQW_LIVE_TRAVEL && r.stationary_ratio == 1);
    for (unsigned bit = ZQW_LIVE_PENETRATION; bit <= ZQW_LIVE_VRAM; bit <<= 1) {
        live_trace(samples);
        live_inject(&samples[50], &b, bit);
        assert(zqw_evaluate_live(ZQW_HOUSE, samples, 99, &b, &r));
        assert(!r.passed && r.fault_mask == bit);
        if (bit == ZQW_LIVE_FRAME_TIME) assert(r.p99_us == 30000 && r.p95_us < 100);
        if (bit == ZQW_LIVE_STREAMING) assert(r.streaming_stalls == 1);
        if (bit == ZQW_LIVE_MISSING_COLLISION) assert(r.missing_collision_tiles == 1);
    }
}

static void live_rejected(enum zqw_world world, const struct zqw_live_sample *s, size_t count,
                          const struct zqw_live_budget *b)
{
    struct zqw_live_report r;
    unsigned char zero[sizeof r] = {0};
    memset(&r, 255, sizeof r);
    assert(!zqw_evaluate_live(world, s, count, b, &r));
    assert(memcmp(&r, zero, sizeof r) == 0);
}

static void live_invalid(void)
{
    struct zqw_live_sample s = {0};
    struct zqw_live_budget b;
    assert(zqw_live_budget_for_world(ZQW_HOUSE, &b));
    live_rejected(ZQW_WORLD_COUNT, &s, 1, &b);
    live_rejected(ZQW_HOUSE, NULL, 1, &b);
    live_rejected(ZQW_HOUSE, &s, 1, NULL);
    live_rejected(ZQW_HOUSE, &s, 0, &b);
    live_rejected(ZQW_HOUSE, &s, ZQW_LIVE_MAX_SAMPLES + 1, &b);
    assert(!zqw_evaluate_live(ZQW_HOUSE, &s, 1, &b, NULL));
    s.velocity_mps[0] = NAN;
    live_rejected(ZQW_HOUSE, &s, 1, &b);
    s.velocity_mps[0] = 0;
    s.pos[1] = INFINITY;
    live_rejected(ZQW_HOUSE, &s, 1, &b);
    s.pos[1] = 0;
    s.cpu_us = -1;
    live_rejected(ZQW_HOUSE, &s, 1, &b);
    s.cpu_us = 0;
    s.visible_instances = 1;
    live_rejected(ZQW_HOUSE, &s, 1, &b);
    s.visible_instances = 0;
    struct zqw_live_budget bad = b;
    bad.p95_us = -1;
    live_rejected(ZQW_HOUSE, &s, 1, &bad);
    bad = b;
    bad.p99_us = NAN;
    live_rejected(ZQW_HOUSE, &s, 1, &bad);
    bad = b;
    bad.max_stationary_ratio = 1.5;
    live_rejected(ZQW_HOUSE, &s, 1, &bad);
    bad = b;
    bad.min_travel_m = -1;
    live_rejected(ZQW_HOUSE, &s, 1, &bad);
}

int main(void)
{
    for (int w = 0; w < ZQW_WORLD_COUNT; ++w) {
        baseline(w);
        throttle_smooth(w);
        faults(w);
    }
    geometry();
    budgets();
    invalid();
    puts("PASS six baselines, 48 isolated injections, boundaries and invalid inputs");
    live_baselines();
    live_metrics();
    live_faults();
    live_invalid();
    return 0;
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zrenderqual/zrenderqual.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d failed %s\n", __LINE__, #expr); return false; \
} } while (0)

struct timer { uint64_t samples[4]; unsigned next; };

static uint64_t sample(void *ctx)
{
    struct timer *timer = ctx;
    return timer->next < 4 ? timer->samples[timer->next++] : 0;
}

static bool color(const uint8_t *p, bool plane, bool box, uint8_t front)
{
    CHECK(p[0] == (box ? front : plane ? 32 : 0));
    CHECK(p[1] == (plane ? 128 : 0));
    CHECK(p[2] == (plane ? 192 : 0));
    CHECK(p[3] == (plane ? 255 : 0));
    return true;
}

static bool pixels(const struct zrq_frame *f, unsigned view)
{
    static const uint8_t front[] = {192, 224, 128, 96};
    unsigned half = view % 2 ? 8 : 12;
    uint16_t depth = view % 2 ? 88 : 96;
    unsigned lit = 0;
    for (unsigned i = 0; i < ZRQ_PIXELS; ++i) {
        unsigned x = i % ZRQ_SIDE, y = i / ZRQ_SIDE;
        bool plane = x >= 8 && x <= 56 && y >= 8 && y <= 56;
        bool box = x >= 32-half && x <= 32+half && y >= 24 && y <= 40;
        const uint8_t *p = &f->rgba[4*i];
        CHECK(f->depth[i] == (box ? depth : plane ? 160 : UINT16_MAX));
        CHECK(color(p, plane, box, front[view]));
        lit += p[3] != 0;
    }
    CHECK(lit == 49 * 49);
    CHECK(f->far_rejected >= (2 * half + 1) * 17);
    return true;
}

static bool telemetry(const struct zrq_frame *f)
{
    static const char *const names[] = {"mesh_gen", "cull", "raster"};
    CHECK(zprof_scope_count(&f->profile) == 3);
    CHECK(f->profile.depth == 0 && f->profile.event_count == 3);
    for (unsigned i = 0; i < 3; ++i) {
        const struct zprof_scope *s = zprof_scope_at(&f->profile, i);
        CHECK(s && !strcmp(s->name, names[i]));
        CHECK(s->calls == 1 && s->total_ns == (i+1)*1000);
        CHECK(s->min_ns == s->max_ns && zprof_scope_avg_ns(s) == s->total_ns);
    }
    CHECK(f->stats.n == 1 && f->stats.p50_ns == 6000);
    CHECK(f->stats.p95_ns == 6000 && f->stats.p99_ns == 6000 && f->stats.max_ns == 6000);
    CHECK(f->memory.tag_count == 1 && !f->memory.live && f->memory.peak > 0);
    const struct zprof_mem_tag *tag = &f->memory.tags[0];
    CHECK(tag->alloc_count == 1 && tag->free_count == 1);
    CHECK(!tag->breach && tag->peak == tag->budget);
    return true;
}

static bool qualify(void)
{
    static const uint64_t golden[] = {
        UINT64_C(0xbfe10179f8cfe698), UINT64_C(0x7834deaa038f3ef8),
        UINT64_C(0x9503cde8adfa34d8), UINT64_C(0x52fe7b5573b8aa78)
    };
    struct zrq_frame f;
    for (unsigned i = 0; i < ZRQ_VIEWS; ++i) {
        struct timer t = {{10, 1010, 3010, 6010}, 0};
        CHECK(zrq_render_frame(&f, i, sample, &t, 6000-i));
        CHECK(f.triangles == 12 + 2);
        CHECK(f.visible_mask == 3 && f.drawn_mask == 3);
        CHECK(pixels(&f, i));
        CHECK(f.digest == golden[i]);
        CHECK(t.next == 4 && telemetry(&f));
        CHECK(f.within_budget == (i == 0));
        printf("view %u FNV-1a-64 %016" PRIx64 "\n", i, f.digest);
    }
    return true;
}

static bool failures(void)
{
    struct zrq_frame f;
    static const unsigned char zero[sizeof f] = {0};
    struct timer t = {{1, 2, 3, 2}, 0};
    CHECK(!zrq_render_frame(NULL, 0, sample, &t, 1));
    memset(&f, 0xff, sizeof f);
    CHECK(!zrq_render_frame(&f, ZRQ_VIEWS, sample, &t, 1));
    CHECK(!memcmp(&f, zero, sizeof f));
    memset(&f, 0xff, sizeof f);
    CHECK(!zrq_render_frame(&f, 0, NULL, &t, 1));
    CHECK(!memcmp(&f, zero, sizeof f));
    CHECK(!zrq_render_frame(&f, 0, sample, &t, 1));
    CHECK(t.next == 4 && !memcmp(&f, zero, sizeof f));
    return true;
}

static uint64_t tick(void *ctx)
{
    uint64_t *ns = ctx;
    *ns += 2000;
    return *ns;
}

static bool orbit(void)
{
    static const uint64_t golden[ZRQ_VIEWS] = {
        UINT64_C(0x61d3d1cca9a8a32b), UINT64_C(0x9135bbf398679f23),
        UINT64_C(0xa600db9f4d40346b), UINT64_C(0x5fccb66827a806a3)
    };
    struct zrq_multiview_report orbit_report;
    struct zrq_frame f;
    uint8_t candidate[sizeof f.rgba];
    uint64_t ns = 0;
    CHECK(zrq_qualify_all_views(tick, &ns, 6000, &orbit_report));
    CHECK(orbit_report.passed && orbit_report.coverage_consistent);
    CHECK(orbit_report.max_frame_ns == 6000 && ns == 4 * ZRQ_VIEWS * 2000);
    CHECK(orbit_report.min_coverage_ratio == 2401.0 / ZRQ_PIXELS);
    CHECK(orbit_report.max_coverage_ratio == orbit_report.min_coverage_ratio);
    CHECK(orbit_report.digest == UINT64_C(0x83987fd0ecafc5b9));

    for (unsigned view = 0; view < ZRQ_VIEWS; ++view) {
        CHECK(zrq_render_frame(&f, view, tick, &ns, 6000));
        struct zrq_hw_frame hw = {
            .rgba = f.rgba, .depth = f.depth, .ref_rgba = f.rgba,
            .width = ZRQ_SIDE, .height = ZRQ_SIDE, .cpu_ns = f.stats.max_ns,
            .draw_calls = 2, .triangles_drawn = f.triangles
        };
        const struct zrq_hw_budget *b = &zrq_hw_default_budget_1080p60;
        struct zrq_hw_report r;
        CHECK(zrq_qualify_hw_frame(&hw, b, &r));
        CHECK(r.passed && !r.fault_flags);
        CHECK(r.psnr_db == INFINITY && r.mean_abs_diff == 0);
        CHECK(r.depth_covered_pixels == 2401 && r.non_background_pixels == 2401);
        CHECK(r.min_depth == (view % 2 ? 88 : 96) && r.max_depth == 160);
        CHECK(r.digest == golden[view] && orbit_report.views[view].digest == r.digest);

        memcpy(candidate, f.rgba, sizeof candidate);
        --candidate[4 * (ZRQ_SIDE * 32 + 32) + 3];
        hw.rgba = candidate;
        assert(zrq_qualify_hw_frame(&hw, b, &r));
        CHECK(isfinite(r.psnr_db) && r.psnr_db > b->min_psnr_db);
        CHECK(r.mean_abs_diff == 1.0 / sizeof candidate && r.digest != golden[view]);
    }
    printf("hardware orbit FNV-1a-64 %016" PRIx64 "\n", orbit_report.digest);
    return true;
}

static uint64_t late_reversal(void *ctx)
{
    unsigned *sample_index = ctx;
    static const uint64_t samples[] = {1, 2, 3, 4, 5, 6, 7, 6};
    return *sample_index < sizeof samples / sizeof samples[0] ?
           samples[(*sample_index)++] : 0;
}

static bool orbit_failures(void)
{
    struct zrq_multiview_report r;
    static const unsigned char zero[sizeof r] = {0};
    uint64_t ns = 0;
    CHECK(!zrq_qualify_all_views(tick, &ns, 5999, &r));
    CHECK(!r.passed && r.coverage_consistent && r.max_frame_ns == 6000);
    for (unsigned view = 0; view < ZRQ_VIEWS; ++view)
        CHECK(r.views[view].fault_flags == ZRQ_HW_FAULT_FRAME_BUDGET);
    CHECK(!zrq_qualify_all_views(NULL, &ns, 6000, &r));
    CHECK(!memcmp(&r, zero, sizeof r));
    unsigned late = 0;
    memset(&r, 0xff, sizeof r);
    CHECK(!zrq_qualify_all_views(late_reversal, &late, 6000, &r));
    CHECK(late == 8 && !memcmp(&r, zero, sizeof r));
    return true;
}

static struct zrq_hw_frame small_frame(void)
{
    static const uint8_t gray[] = {127, 127, 127, 255};
    static const uint16_t near[] = {0};
    return (struct zrq_hw_frame){
        .rgba = gray, .depth = near, .width = 1, .height = 1, .draw_calls = 1
    };
}

static bool reports_fault(struct zrq_hw_frame hw, uint32_t expected)
{
    struct zrq_hw_report r;
    CHECK(!zrq_qualify_hw_frame(&hw, &zrq_hw_default_budget_1080p60, &r));
    CHECK(!r.passed && r.fault_flags == expected);
    return true;
}

static bool visual_faults(void)
{
    static const uint8_t black[] = {0, 0, 0, 255}, white[] = {255, 255, 255, 255};
    static const uint16_t clear[] = {UINT16_MAX};
    struct zrq_hw_frame f = small_frame();
    struct zrq_hw_report r;
    struct zrq_hw_budget b = zrq_hw_default_budget_1080p60;
    CHECK(zrq_qualify_hw_frame(&f, &b, &r));
    CHECK(r.mean_luma == 127.0 / 255 && r.saturated_ratio == 0);
    CHECK(r.depth_covered_pixels == 1 && !r.min_depth && !r.max_depth);
    CHECK(r.psnr_db == 0 && r.mean_abs_diff == 0);
    f.rgba = black;
    CHECK(reports_fault(f, ZRQ_HW_FAULT_BLANK));
    f.rgba = white;
    CHECK(reports_fault(f, ZRQ_HW_FAULT_OVEREXPOSED));
    f = small_frame();
    f.depth = clear;
    CHECK(reports_fault(f, ZRQ_HW_FAULT_DEPTH_EMPTY));
    f.depth = NULL;
    CHECK(reports_fault(f, ZRQ_HW_FAULT_DEPTH_EMPTY));
    b.require_nonempty_depth = false;
    CHECK(zrq_qualify_hw_frame(&f, &b, &r));
    CHECK(!r.depth_covered_pixels && !r.min_depth && !r.max_depth);
    f.ref_rgba = black;
    CHECK(reports_fault((struct zrq_hw_frame){
        .rgba = f.rgba, .depth = clear, .ref_rgba = black,
        .width = 1, .height = 1, .draw_calls = 1
    }, ZRQ_HW_FAULT_PARITY | ZRQ_HW_FAULT_DEPTH_EMPTY));
    CHECK(!zrq_qualify_hw_frame(&f, &b, &r));
    CHECK(r.fault_flags == ZRQ_HW_FAULT_PARITY && r.mean_abs_diff == 95.25);
    return true;
}

static bool budget_faults(void)
{
    struct zrq_hw_frame f = small_frame();
    struct zrq_hw_report r;
    const struct zrq_hw_budget *b = &zrq_hw_default_budget_1080p60;
    CHECK(b->frame_budget_ns == 16700000);
    f.cpu_ns = f.gpu_ns = b->frame_budget_ns;
    f.ram_bytes = b->max_ram_bytes;
    f.vram_bytes = b->max_vram_bytes;
    CHECK(zrq_qualify_hw_frame(&f, b, &r));
    f.gpu_ns = 25000000;
    CHECK(!zrq_qualify_hw_frame(&f, b, &r));
    CHECK(r.fault_flags == ZRQ_HW_FAULT_FRAME_BUDGET && r.frame_ns == 25000000);
    f.gpu_ns = 0;
    ++f.cpu_ns;
    CHECK(reports_fault(f, ZRQ_HW_FAULT_FRAME_BUDGET));
    f.cpu_ns = 0;
    ++f.vram_bytes;
    CHECK(reports_fault(f, ZRQ_HW_FAULT_VRAM));
    ++f.ram_bytes;
    --f.vram_bytes;
    CHECK(reports_fault(f, ZRQ_HW_FAULT_RAM));
    --f.ram_bytes;
    f.draw_calls = 0;
    CHECK(reports_fault(f, ZRQ_HW_FAULT_ZERO_DRAWS));
    return true;
}

static bool rejects(const struct zrq_hw_frame *f, const struct zrq_hw_budget *b)
{
    struct zrq_hw_report r;
    static const unsigned char zero[sizeof r] = {0};
    memset(&r, 0xff, sizeof r);
    CHECK(!zrq_qualify_hw_frame(f, b, &r));
    CHECK(!memcmp(&r, zero, sizeof r));
    return true;
}

static bool invalid_input(void)
{
    struct zrq_hw_frame f = small_frame();
    struct zrq_hw_budget b = zrq_hw_default_budget_1080p60;
    CHECK(!zrq_qualify_hw_frame(&f, &b, NULL));
    CHECK(rejects(NULL, &b));
    CHECK(rejects(&f, NULL));
    f.width = 0;
    CHECK(rejects(&f, &b));
    f.width = f.height = UINT32_MAX;
    CHECK(rejects(&f, &b));
    f = small_frame();
    f.rgba = NULL;
    CHECK(rejects(&f, &b));
    f = small_frame();
    b.min_coverage_ratio = NAN;
    CHECK(rejects(&f, &b));
    b.min_coverage_ratio = -0.01;
    CHECK(rejects(&f, &b));
    b.min_coverage_ratio = 0;
    b.max_saturated_ratio = 1.01;
    CHECK(rejects(&f, &b));
    b.max_saturated_ratio = 1;
    b.min_psnr_db = INFINITY;
    CHECK(rejects(&f, &b));
    b.min_psnr_db = 0;
    b.max_mean_abs_diff = NAN;
    CHECK(rejects(&f, &b));
    return true;
}

int main(void)
{
    return qualify() && failures() && orbit() && orbit_failures() &&
           visual_faults() && budget_faults() && invalid_input() ? 0 : 1;
}

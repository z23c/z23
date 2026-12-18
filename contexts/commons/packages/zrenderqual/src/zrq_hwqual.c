/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zrenderqual/zrenderqual.h"

#include <math.h>
#include <stddef.h>
#include <string.h>

const struct zrq_hw_budget zrq_hw_default_budget_1080p60 = {
    .frame_budget_ns = UINT64_C(16700000),
    .max_ram_bytes = UINT64_C(256) * 1024 * 1024,
    .max_vram_bytes = UINT64_C(512) * 1024 * 1024,
    .min_coverage_ratio = 0.01,
    .max_saturated_ratio = 0.05,
    .min_psnr_db = 35.0,
    .max_mean_abs_diff = 4.0,
    .require_nonempty_depth = true
};

static const uint64_t fnv_offset = UINT64_C(14695981039346656037);

static uint64_t hash_le(uint64_t hash, uint64_t value, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i) {
        hash = (hash ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

static bool valid_ratio(double value)
{
    return isfinite(value) && value >= 0 && value <= 1;
}

static bool valid_budget(const struct zrq_hw_budget *b)
{
    return b && valid_ratio(b->min_coverage_ratio) &&
           valid_ratio(b->max_saturated_ratio) &&
           isfinite(b->min_psnr_db) && b->min_psnr_db >= 0 &&
           isfinite(b->max_mean_abs_diff) &&
           b->max_mean_abs_diff >= 0 && b->max_mean_abs_diff <= 255;
}

static size_t pixel_count(const struct zrq_hw_frame *f)
{
    if (!f || !f->rgba || !f->width || !f->height)
        return 0;
    uint64_t pixels = (uint64_t)f->width * f->height;
    if (pixels > SIZE_MAX / 4 || pixels > PTRDIFF_MAX / 4)
        return 0;
    return (size_t)pixels;
}

static void measure_depth(struct zrq_hw_report *r, uint16_t depth)
{
    if (depth == UINT16_MAX)
        return;
    if (!r->depth_covered_pixels || depth < r->min_depth)
        r->min_depth = depth;
    if (depth > r->max_depth)
        r->max_depth = depth;
    ++r->depth_covered_pixels;
}

static void measure_color(const struct zrq_hw_frame *f, size_t pixels,
                          struct zrq_hw_report *r)
{
    uint64_t saturated = 0;
    double luma_sum = 0;
    uint64_t digest = hash_le(fnv_offset, f->width, 4);
    digest = hash_le(digest, f->height, 4);
    digest = hash_le(digest, f->depth != NULL, 1);
    for (size_t i = 0; i < pixels; ++i) {
        const uint8_t *p = f->rgba + 4 * i;
        uint32_t luma = UINT32_C(2126) * p[0] + UINT32_C(7152) * p[1] +
                        UINT32_C(722) * p[2];
        luma_sum += luma;
        r->non_background_pixels += luma != 0;
        saturated += luma >= UINT32_C(2500000);
        for (unsigned channel = 0; channel < 4; ++channel)
            digest = hash_le(digest, p[channel], 1);
        if (f->depth) {
            measure_depth(r, f->depth[i]);
            digest = hash_le(digest, f->depth[i], 2);
        }
    }
    r->coverage_ratio = (double)r->non_background_pixels / (double)pixels;
    r->mean_luma = luma_sum / (255.0 * 10000 * (double)pixels);
    r->saturated_ratio = (double)saturated / (double)pixels;
    r->digest = digest;
}

static void measure_parity(const struct zrq_hw_frame *f, size_t samples,
                           struct zrq_hw_report *r)
{
    double squared_error = 0, abs_error = 0;
    for (size_t i = 0; i < samples; ++i) {
        int diff = (int)f->rgba[i] - (int)f->ref_rgba[i];
        abs_error += diff < 0 ? -diff : diff;
        squared_error += (double)diff * diff;
    }
    r->mean_abs_diff = abs_error / (double)samples;
    r->psnr_db = squared_error == 0 ? INFINITY :
                 10.0 * log10(255.0 * 255.0 * (double)samples / squared_error);
}

static uint32_t faults(const struct zrq_hw_frame *f,
                       const struct zrq_hw_budget *b,
                       const struct zrq_hw_report *r)
{
    uint32_t flags = 0;
    if (!r->non_background_pixels || r->coverage_ratio < b->min_coverage_ratio)
        flags |= ZRQ_HW_FAULT_BLANK;
    if (r->saturated_ratio > b->max_saturated_ratio)
        flags |= ZRQ_HW_FAULT_OVEREXPOSED;
    if (b->require_nonempty_depth && !r->depth_covered_pixels)
        flags |= ZRQ_HW_FAULT_DEPTH_EMPTY;
    if (f->ref_rgba && (r->psnr_db < b->min_psnr_db ||
                       r->mean_abs_diff > b->max_mean_abs_diff))
        flags |= ZRQ_HW_FAULT_PARITY;
    if (r->frame_ns > b->frame_budget_ns)
        flags |= ZRQ_HW_FAULT_FRAME_BUDGET;
    if (f->ram_bytes > b->max_ram_bytes)
        flags |= ZRQ_HW_FAULT_RAM;
    if (f->vram_bytes > b->max_vram_bytes)
        flags |= ZRQ_HW_FAULT_VRAM;
    if (!f->draw_calls)
        flags |= ZRQ_HW_FAULT_ZERO_DRAWS;
    return flags;
}

bool zrq_qualify_hw_frame(const struct zrq_hw_frame *frame,
                          const struct zrq_hw_budget *budget,
                          struct zrq_hw_report *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    size_t pixels = pixel_count(frame);
    if (!pixels || !valid_budget(budget))
        return false;

    measure_color(frame, pixels, out);
    if (frame->ref_rgba)
        measure_parity(frame, pixels * 4, out);
    out->frame_ns = frame->cpu_ns > frame->gpu_ns ? frame->cpu_ns : frame->gpu_ns;
    out->fault_flags = faults(frame, budget, out);
    out->passed = out->fault_flags == 0;
    return out->passed;
}

static uint32_t draw_count(uint32_t mask)
{
    uint32_t count = 0;
    for (; mask; mask &= mask - 1)
        ++count;
    return count;
}

bool zrq_qualify_all_views(zrq_clock clock, void *context, uint64_t budget_ns,
                           struct zrq_multiview_report *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    struct zrq_frame frame;
    struct zrq_hw_budget budget = zrq_hw_default_budget_1080p60;
    budget.frame_budget_ns = budget_ns;
    out->min_coverage_ratio = 1;
    out->digest = fnv_offset;
    bool all_passed = true;

    for (unsigned view = 0; view < ZRQ_VIEWS; ++view) {
        if (!zrq_render_frame(&frame, view, clock, context, budget_ns)) {
            memset(out, 0, sizeof *out);
            return false;
        }
        struct zrq_hw_frame hw = {
            .rgba = frame.rgba, .depth = frame.depth,
            .width = ZRQ_SIDE, .height = ZRQ_SIDE,
            .cpu_ns = frame.stats.max_ns, .ram_bytes = frame.memory.peak,
            .draw_calls = draw_count(frame.drawn_mask), .triangles_drawn = frame.triangles
        };
        struct zrq_hw_report *r = &out->views[view];
        if (!zrq_qualify_hw_frame(&hw, &budget, r))
            all_passed = false;
        if (r->coverage_ratio < out->min_coverage_ratio)
            out->min_coverage_ratio = r->coverage_ratio;
        if (r->coverage_ratio > out->max_coverage_ratio)
            out->max_coverage_ratio = r->coverage_ratio;
        if (r->frame_ns > out->max_frame_ns)
            out->max_frame_ns = r->frame_ns;
        out->digest = hash_le(out->digest, r->digest, 8);
    }
    out->coverage_consistent = out->max_coverage_ratio - out->min_coverage_ratio <= 0.02;
    out->passed = all_passed && out->coverage_consistent;
    return out->passed;
}

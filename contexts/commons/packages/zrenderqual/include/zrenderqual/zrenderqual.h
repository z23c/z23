/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZRENDERQUAL_H
#define ZRENDERQUAL_H

#include <stdbool.h>
#include <stdint.h>
#include "zprofile/zprofile.h"

enum { ZRQ_SIDE = 64, ZRQ_PIXELS = ZRQ_SIDE * ZRQ_SIDE, ZRQ_VIEWS = 4 };

struct zrq_frame {
    uint8_t rgba[ZRQ_PIXELS * 4];
    uint16_t depth[ZRQ_PIXELS]; /* normalized depth in 1/256 units, UINT16_MAX clear */
    uint32_t triangles, visible_mask, drawn_mask, far_rejected;
    uint64_t digest;
    struct zprof_ctx profile;
    struct zprof_frame_stats stats;
    struct zprof_mem_track memory;
    bool within_budget;
};

typedef uint64_t (*zrq_clock)(void *context);

/* Views 0..3 orbit from +Z through +X. Supply four nondecreasing timestamps
 * in ns via clock, with context separate from out. Failure clears all of out.
 * A budget overrun is a successful measurement with within_budget false. */
bool zrq_render_frame(struct zrq_frame *out, unsigned view, zrq_clock clock,
                      void *context, uint64_t budget_ns);

struct zrq_hw_frame {
    /* Packed row-major RGBA8 and optional depth and reference planes. */
    const uint8_t *rgba;
    const uint16_t *depth; /* UINT16_MAX is clear; zero is valid depth. */
    const uint8_t *ref_rgba;
    uint32_t width, height;
    uint64_t cpu_ns, gpu_ns, ram_bytes, vram_bytes;
    uint32_t draw_calls, triangles_drawn, triangles_culled;
};

struct zrq_hw_budget {
    uint64_t frame_budget_ns, max_ram_bytes, max_vram_bytes;
    double min_coverage_ratio, max_saturated_ratio;
    double min_psnr_db, max_mean_abs_diff;
    bool require_nonempty_depth;
};

extern const struct zrq_hw_budget zrq_hw_default_budget_1080p60;

enum zrq_hw_fault {
    ZRQ_HW_FAULT_BLANK         = 1u << 0,
    ZRQ_HW_FAULT_OVEREXPOSED   = 1u << 1,
    ZRQ_HW_FAULT_DEPTH_EMPTY   = 1u << 2,
    ZRQ_HW_FAULT_PARITY        = 1u << 3,
    ZRQ_HW_FAULT_FRAME_BUDGET  = 1u << 4,
    ZRQ_HW_FAULT_RAM           = 1u << 5,
    ZRQ_HW_FAULT_VRAM          = 1u << 6,
    ZRQ_HW_FAULT_ZERO_DRAWS    = 1u << 7
};

struct zrq_hw_report {
    uint64_t non_background_pixels, depth_covered_pixels;
    double coverage_ratio, mean_luma, saturated_ratio;
    uint16_t min_depth, max_depth;
    double psnr_db, mean_abs_diff;
    uint64_t frame_ns, digest;
    uint32_t fault_flags;
    bool passed;
};

/* Buffers must span the declared dimensions and be separate from out.
 * Returns the qualification verdict. Invalid input zeroes the report.
 * Luma is normalized to [0,1]; parity compares all RGBA channel values.
 * Absent reference leaves parity metrics zero. An exact match gives +infinity
 * PSNR. With no covered depth samples, both depth extrema are zero. */
bool zrq_qualify_hw_frame(const struct zrq_hw_frame *frame,
                          const struct zrq_hw_budget *budget,
                          struct zrq_hw_report *out);

struct zrq_multiview_report {
    struct zrq_hw_report views[ZRQ_VIEWS];
    double min_coverage_ratio, max_coverage_ratio;
    uint64_t max_frame_ns, digest;
    bool coverage_consistent, passed;
};

/* Run the four software fixture views with the caller's clock and time
 * budget. A coverage spread of at most 2 percentage points is consistent.
 * A render error clears out; qualification faults retain all view reports. */
bool zrq_qualify_all_views(zrq_clock clock, void *context, uint64_t budget_ns,
                           struct zrq_multiview_report *out);

#endif

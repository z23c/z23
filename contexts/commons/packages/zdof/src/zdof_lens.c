/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdof_internal.h"

#include <float.h>
#include <math.h>

static bool zdof_band(double v, double lo, double hi, bool open_lo)
{
    if (!isfinite(v))
        return false;
    if (open_lo) {
        if (!(v > lo))
            return false;
    } else if (!(v >= lo)) {
        return false;
    }
    return v <= hi;
}

static bool zdof_blades_ok(uint32_t blades)
{
    if (blades == 0)
        return true;
    return blades >= 5u && blades <= 9u;
}

bool zdof_lens_ok(const struct zdof_lens *lens)
{
    if (!lens)
        return false;
    if (!zdof_band(lens->focal_length_mm, 1.0, 2000.0, true))
        return false;
    if (!zdof_band(lens->aperture_fstop, 0.7, 64.0, false))
        return false;
    if (!zdof_band(lens->sensor_height_mm, 1.0, 200.0, true))
        return false;
    if (!zdof_band(lens->max_coc_px, 0.0, 64.0, true))
        return false;
    if (!isfinite(lens->focus_distance_m))
        return false;
    if (!(lens->focus_distance_m > lens->focal_length_mm / 1000.0))
        return false;
    return zdof_blades_ok(lens->blades);
}

static double zdof_nonfinite(void)
{
    volatile double zero = 0.0;
    return zero / zero;
}

/* d_mm = f^2 / (N * (S1 - f)) * (S2 - S1) / S2, with f, S1, S2 in mm. */
static double zdof_coc_raw(const struct zdof_lens *lens, uint32_t image_height,
                           double depth_m)
{
    double f = lens->focal_length_mm;
    double s1 = lens->focus_distance_m * 1000.0;
    double s2 = depth_m * 1000.0;
    double gap = s1 - f;
    double denom = lens->aperture_fstop * gap;
    if (!(denom > 0.0) || !(s2 > 0.0))
        return zdof_nonfinite();
    double ff = f * f;
    double delta = s2 - s1;
    double ratio = delta / s2;
    double d_mm = ff / denom;
    d_mm = d_mm * ratio;
    double scale = (double)image_height / lens->sensor_height_mm;
    return d_mm * scale;
}

static double zdof_coc_clamp(double coc, double depth_m, double focus_m, double lim)
{
    if (!isfinite(coc)) {
        if (depth_m > focus_m)
            coc = lim;
        else if (depth_m < focus_m)
            coc = -lim;
        else
            coc = 0.0;
    }
    if (coc > lim)
        return lim;
    if (coc < -lim)
        return -lim;
    return coc;
}

bool zdof_coc_px(const struct zdof_lens *lens, uint32_t image_height,
                 double depth_m, double *out_signed_coc_px)
{
    if (!lens || !out_signed_coc_px)
        return false;
    if (zdof_overlap(lens, sizeof *lens, out_signed_coc_px, sizeof *out_signed_coc_px))
        return false;
    if (!zdof_lens_ok(lens))
        return false;
    if (image_height == 0)
        return false;
    if (!isfinite(depth_m) || !(depth_m > 0.0))
        return false;
    double coc = zdof_coc_raw(lens, image_height, depth_m);
    *out_signed_coc_px = zdof_coc_clamp(coc, depth_m, lens->focus_distance_m,
                                        lens->max_coc_px);
    return true;
}

bool zdof_depth_finite(const float *depth, uint32_t n)
{
    if (!depth && n)
        return false;
    for (uint32_t i = 0; i < n; i++) {
        double v = (double)depth[i];
        if (!isfinite(v) || !(v > 0.0))
            return false;
    }
    return true;
}

bool zdof_rgb_finite(const float *rgb, uint32_t n)
{
    if (!rgb && n)
        return false;
    for (uint32_t i = 0; i < n; i++) {
        double v = (double)rgb[i];
        if (!isfinite(v) || v < 0.0)
            return false;
    }
    return true;
}

void zdof_fill_coc(const struct zdof_lens *lens, uint32_t width, uint32_t height,
                   const float *depth_m, float *coc_px)
{
    uint32_t n = width * height;
    for (uint32_t i = 0; i < n; i++) {
        double coc = 0.0;
        if (!zdof_coc_px(lens, height, (double)depth_m[i], &coc))
            coc = 0.0;
        coc_px[i] = (float)coc;
    }
}

static int zdof_focus_class(float coc)
{
    if (coc <= -0.5f)
        return -1;
    if (coc >= 0.5f)
        return 1;
    return 0;
}

static void zdof_stats_add(struct zdof_stats *stats, float coc)
{
    if (coc < stats->min_coc_px)
        stats->min_coc_px = coc;
    if (coc > stats->max_coc_px)
        stats->max_coc_px = coc;
    int kind = zdof_focus_class(coc);
    if (kind < 0)
        stats->near_pixels++;
    else if (kind > 0)
        stats->far_pixels++;
    else
        stats->in_focus_pixels++;
}

void zdof_summarize(const float *coc_px, uint32_t n, struct zdof_stats *stats)
{
    struct zdof_stats local;
    local.min_coc_px = FLT_MAX;
    local.max_coc_px = -FLT_MAX;
    local.near_pixels = 0;
    local.in_focus_pixels = 0;
    local.far_pixels = 0;
    for (uint32_t i = 0; i < n; i++)
        zdof_stats_add(&local, coc_px[i]);
    *stats = local;
}

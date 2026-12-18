/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcapture/zcapture.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { ZCAP_MAX_PIXELS = 4194304 };

static bool zcap_frame_size(const struct zcap_frame *frame, size_t *pixels)
{
    size_t w, h, n;
    if (!frame || !frame->rgb || frame->width == 0u || frame->height == 0u)
        return false;
    w = (size_t)frame->width;
    h = (size_t)frame->height;
    if (w > SIZE_MAX / h)
        return false;
    n = w * h;
    if (n > (size_t)ZCAP_MAX_PIXELS || n > SIZE_MAX / 3u)
        return false;
    *pixels = n;
    return true;
}

bool zcap_clear(struct zcap_frame *frame, const uint8_t rgb[3], float depth_val,
                uint32_t bg_id)
{
    size_t n, i;
    if (!rgb || !isfinite(depth_val) || !zcap_frame_size(frame, &n))
        return false;
    for (i = 0u; i < n; i++) {
        frame->rgb[i * 3u] = rgb[0];
        frame->rgb[i * 3u + 1u] = rgb[1];
        frame->rgb[i * 3u + 2u] = rgb[2];
        if (frame->depth)
            frame->depth[i] = depth_val;
        if (frame->object_ids)
            frame->object_ids[i] = bg_id;
    }
    return true;
}

static bool zcap_depth_pass(const struct zcap_frame *frame, size_t idx, float depth_val)
{
    return !frame->depth || depth_val <= frame->depth[idx];
}

bool zcap_draw_rect(struct zcap_frame *frame, uint32_t x, uint32_t y, uint32_t w,
                    uint32_t h, const uint8_t rgb[3], float depth_val,
                    uint32_t object_id)
{
    uint64_t x_end, y_end;
    uint32_t px, py;
    size_t n;
    if (!rgb || !isfinite(depth_val) || !zcap_frame_size(frame, &n))
        return false;
    if (w == 0u || h == 0u || x >= frame->width || y >= frame->height)
        return true;
    x_end = (uint64_t)x + (uint64_t)w;
    y_end = (uint64_t)y + (uint64_t)h;
    if (x_end > frame->width)
        x_end = frame->width;
    if (y_end > frame->height)
        y_end = frame->height;
    for (py = y; py < (uint32_t)y_end; py++) {
        for (px = x; px < (uint32_t)x_end; px++) {
            size_t idx = (size_t)py * frame->width + px;
            size_t off = idx * 3u;
            if (!zcap_depth_pass(frame, idx, depth_val))
                continue;
            frame->rgb[off] = rgb[0];
            frame->rgb[off + 1u] = rgb[1];
            frame->rgb[off + 2u] = rgb[2];
            if (frame->depth)
                frame->depth[idx] = depth_val;
            if (frame->object_ids)
                frame->object_ids[idx] = object_id;
        }
    }
    return true;
}

static void zcap_stats_add(struct zcap_object_stats *stats, uint32_t x, uint32_t y,
                           const float *depth)
{
    if (stats->pixel_count == 0u) {
        stats->min_x = stats->max_x = x;
        stats->min_y = stats->max_y = y;
    } else {
        if (x < stats->min_x)
            stats->min_x = x;
        if (x > stats->max_x)
            stats->max_x = x;
        if (y < stats->min_y)
            stats->min_y = y;
        if (y > stats->max_y)
            stats->max_y = y;
    }
    if (depth) {
        if (stats->pixel_count == 0u) {
            stats->min_depth = stats->max_depth = *depth;
        } else {
            if (*depth < stats->min_depth)
                stats->min_depth = *depth;
            if (*depth > stats->max_depth)
                stats->max_depth = *depth;
        }
    }
    stats->pixel_count++;
}

bool zcap_query_object(const struct zcap_frame *frame, uint32_t object_id,
                       struct zcap_object_stats *out)
{
    struct zcap_object_stats stats = { 0 };
    size_t n, i;
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!zcap_frame_size(frame, &n) || !frame->object_ids)
        return false;
    for (i = 0u; i < n; i++) {
        uint32_t x, y;
        if (frame->object_ids[i] != object_id)
            continue;
        if (frame->depth && !isfinite(frame->depth[i]))
            return false;
        x = (uint32_t)(i % frame->width);
        y = (uint32_t)(i / frame->width);
        zcap_stats_add(&stats, x, y, frame->depth ? &frame->depth[i] : NULL);
    }
    stats.object_id = object_id;
    stats.coverage_frac = (float)((double)stats.pixel_count / (double)n);
    *out = stats;
    return true;
}

bool zcap_compare_rgb(const struct zcap_frame *a, const struct zcap_frame *b,
                      uint8_t channel_tol, struct zcap_diff_report *out)
{
    struct zcap_diff_report report = { 0 };
    double squared_sum = 0.0;
    size_t an, bn, i;
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!zcap_frame_size(a, &an) || !zcap_frame_size(b, &bn))
        return false;
    if (an != bn || a->width != b->width || a->height != b->height)
        return false;
    for (i = 0u; i < an; i++) {
        unsigned channel;
        bool changed = false;
        for (channel = 0u; channel < 3u; channel++) {
            size_t off = i * 3u + channel;
            int delta = (int)a->rgb[off] - (int)b->rgb[off];
            if (delta < 0)
                delta = -delta;
            if (delta > (int)report.max_channel_delta)
                report.max_channel_delta = (uint8_t)delta;
            if (delta > (int)channel_tol)
                changed = true;
            squared_sum += (double)(delta * delta);
        }
        if (changed)
            report.changed_pixels++;
    }
    report.mse = squared_sum / ((double)an * 3.0);
    report.psnr_db = report.mse == 0.0 ? 999.0 : 10.0 * log10(65025.0 / report.mse);
    report.identical = report.max_channel_delta == 0u;
    *out = report;
    return true;
}

bool zcap_encode_ppm(const struct zcap_frame *frame, uint8_t *out_buf,
                     size_t out_cap, size_t *out_len)
{
    char header[64];
    size_t pixels, header_len, payload_len, total;
    int written;
    if (!out_len)
        return false;
    *out_len = 0u;
    if (!out_buf || !zcap_frame_size(frame, &pixels))
        return false;
    written = snprintf(header, sizeof header, "P6\n%" PRIu32 " %" PRIu32 "\n255\n",
                       frame->width, frame->height);
    if (written < 0 || (size_t)written >= sizeof header)
        return false;
    header_len = (size_t)written;
    payload_len = pixels * 3u;
    if (header_len > SIZE_MAX - payload_len)
        return false;
    total = header_len + payload_len;
    if (out_cap < total)
        return false;
    memcpy(out_buf, header, header_len);
    memcpy(out_buf + header_len, frame->rgb, payload_len);
    *out_len = total;
    return true;
}

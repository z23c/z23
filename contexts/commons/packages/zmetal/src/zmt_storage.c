/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zmt_internal.h"

static bool tile_device_valid(const zmt_device *device)
{
    return !device->memoryless ||
           (device->tile_width && device->tile_height && device->tile_budget);
}

static bool storage_request_valid(zmt_storage_request request)
{
    if (request.transient_attachment)
        return request.gpu_access && !request.cpu_access && request.tile_bytes;
    return request.cpu_access || request.gpu_access;
}

zmt_status zmt_plan_storage(const zmt_device *device, zmt_storage_request request,
                            zmt_storage_plan *plan)
{
    if (!zmt_span(device, 1, sizeof *device) || !zmt_span(plan, 1, sizeof *plan) ||
        zmt_overlap(device, sizeof *device, plan, sizeof *plan))
        return ZMT_INVALID;
    if (!tile_device_valid(device) || !storage_request_valid(request))
        return ZMT_INVALID;

    zmt_storage_plan next = { .mode = ZMT_PRIVATE };
    if (request.cpu_access) {
        next.staged_blit = request.gpu_access && !device->unified;
        next.mode = next.staged_blit ? ZMT_PRIVATE : ZMT_SHARED;
    }
    if (request.transient_attachment && device->memoryless &&
        request.tile_bytes <= device->tile_budget)
        next.mode = ZMT_MEMORYLESS;
    *plan = next;
    return ZMT_OK;
}

static bool attachment_valid(zmt_attachment a)
{
    if (!a.bytes_per_sample || !a.samples || (a.samples & (a.samples - 1)))
        return false;
    if ((unsigned)a.load > ZMT_CLEAR || (unsigned)a.store > ZMT_STORE_AND_RESOLVE)
        return false;
    return a.store < ZMT_RESOLVE || a.samples > 1;
}

typedef struct {
    uint64_t tile, private_dram, resolve;
} attachment_bytes;

static bool measure_attachment(zmt_attachment a, uint64_t frame_pixels,
                               uint64_t tile_pixels, attachment_bytes *out)
{
    uint64_t pixel_bytes = (uint64_t)a.bytes_per_sample * a.samples;
    uint64_t surface, resolve = 0;
    if (!zmt_mul(tile_pixels, pixel_bytes, &out->tile) ||
        !zmt_mul(frame_pixels, pixel_bytes, &surface))
        return false;
    if (a.store >= ZMT_RESOLVE && !zmt_mul(frame_pixels, a.bytes_per_sample, &resolve))
        return false;

    uint64_t loads = a.load == ZMT_LOAD ? surface : 0;
    uint64_t stores = a.store == ZMT_STORE || a.store == ZMT_STORE_AND_RESOLVE ? surface : 0;
    uint64_t traffic;
    out->resolve = resolve;
    return zmt_add(loads, stores, &traffic) && zmt_add(traffic, resolve, &out->private_dram);
}

static bool attachment_traffic(zmt_attachment a, uint64_t frame_pixels,
                              uint64_t tile_pixels, zmt_attachment_plan *plan,
                              zmt_pass_plan *totals, uint64_t tile_budget)
{
    attachment_bytes bytes;
    if (!measure_attachment(a, frame_pixels, tile_pixels, &bytes))
        return false;
    bool memoryless = a.transient && tile_budget && bytes.tile <= tile_budget - totals->tile_bytes;
    uint64_t planned = memoryless ? bytes.resolve : bytes.private_dram;
    if (!zmt_add(totals->private_dram_bytes, bytes.private_dram, &totals->private_dram_bytes) ||
        !zmt_add(totals->planned_dram_bytes, planned, &totals->planned_dram_bytes))
        return false;
    if (memoryless)
        totals->tile_bytes += bytes.tile;

    *plan = (zmt_attachment_plan){
        .storage = memoryless ? ZMT_MEMORYLESS : ZMT_PRIVATE,
        .load = memoryless && a.load == ZMT_LOAD ? ZMT_LOAD_DONT_CARE : a.load,
        .store = memoryless ? (bytes.resolve ? ZMT_RESOLVE : ZMT_STORE_DONT_CARE) : a.store,
        .tile_bytes = memoryless ? bytes.tile : 0,
    };
    return true;
}

static bool pass_buffers(const zmt_device *device, const zmt_attachment *attachments,
    size_t count, const zmt_attachment_plan *plans, const zmt_pass_plan *out)
{
    if (!zmt_span(device, 1, sizeof *device) || !zmt_span(out, 1, sizeof *out) ||
        !zmt_span(attachments, count, sizeof *attachments) ||
        !zmt_span(plans, count, sizeof *plans))
        return false;
    size_t in_bytes = count * sizeof *attachments;
    size_t out_bytes = count * sizeof *plans;
    return !zmt_overlap(plans, out_bytes, attachments, in_bytes) &&
           !zmt_overlap(plans, out_bytes, device, sizeof *device) &&
           !zmt_overlap(out, sizeof *out, plans, out_bytes) &&
           !zmt_overlap(out, sizeof *out, device, sizeof *device) &&
           !zmt_overlap(out, sizeof *out, attachments, in_bytes);
}

zmt_status zmt_plan_render_pass(const zmt_device *device, uint32_t width, uint32_t height,
    const zmt_attachment *attachments, size_t count, zmt_attachment_plan *plans,
    zmt_pass_plan *out)
{
    if (!width || !height || !count || !pass_buffers(device, attachments, count, plans, out) ||
        !tile_device_valid(device))
        return ZMT_INVALID;

    uint64_t pixels = (uint64_t)width * height;
    uint64_t tile_pixels = device->memoryless ? (uint64_t)device->tile_width * device->tile_height : 0;
    uint64_t budget = device->memoryless ? device->tile_budget : 0;
    zmt_pass_plan totals = {0};
    for (size_t i = 0; i < count; ++i) {
        zmt_attachment_plan ignored;
        if (!attachment_valid(attachments[i]) ||
            attachments[i].samples != attachments[0].samples ||
            !attachment_traffic(attachments[i], pixels, tile_pixels, &ignored, &totals, budget))
            return ZMT_INVALID;
    }

    zmt_pass_plan verified = {0};
    for (size_t i = 0; i < count; ++i)
        attachment_traffic(attachments[i], pixels, tile_pixels, plans + i, &verified, budget);
    totals.dram_saved = totals.private_dram_bytes - totals.planned_dram_bytes;
    *out = totals;
    return ZMT_OK;
}

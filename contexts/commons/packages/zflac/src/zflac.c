/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflac_internal.h"

#include <string.h>

const char *zflac_status_name(int status)
{
    static const char *const names[] = {
        "ok", "arg", "magic", "trunc", "info", "sync", "header", "crc",
        "utf8", "subframe", "residual", "order", "overflow", "range",
        "capacity"
    };

    if (status < 0 || status >= (int)(sizeof names / sizeof names[0]))
        return "unknown";
    return names[status];
}

static void zf_clear(zflac_info *info, uint32_t *frames, uint64_t *samples)
{
    if (info)
        memset(info, 0, sizeof *info);
    if (frames)
        *frames = 0;
    if (samples)
        *samples = 0;
}

static int zf_args(const uint8_t *src, size_t n, int32_t *pcm, size_t cap,
                   zflac_info *info)
{
    uintptr_t in = (uintptr_t)src, out = (uintptr_t)pcm;

    if (info == NULL || pcm == NULL || cap > SIZE_MAX / sizeof *pcm)
        return ZFLAC_ERR_ARG;
    if (src == NULL && n != 0u)
        return ZFLAC_ERR_ARG;
    if (n && cap) {
        /* Compare distances so neither end address can wrap. */
        if (out >= in ? out - in < n : in - out < cap * sizeof *pcm)
            return ZFLAC_ERR_ARG;
    }
    return ZFLAC_OK;
}

static int zf_frames(const uint8_t *src, size_t n, size_t off, int32_t *pcm,
                     size_t pcm_cap, zflac_info *info, uint32_t *frame_count,
                     uint64_t *sample_count)
{
    uint64_t done = 0;
    uint32_t frames = 0;

    while (off < n) {
        uint32_t got = 0;
        size_t used = 0;
        int st;

        if (info->total_samples && done == info->total_samples)
            return ZFLAC_ERR_RANGE;
        st = zf_one_frame(src, n, off, info, pcm, pcm_cap, done, &got, &used);
        if (st)
            return st;
        if (frames == UINT32_MAX)
            return ZFLAC_ERR_RANGE;
        done += got;
        frames++;
        off += used;
        if (info->total_samples && done == info->total_samples)
            break;
    }
    if (info->total_samples && done != info->total_samples)
        return ZFLAC_ERR_TRUNC;
    if (off != n)
        return ZFLAC_ERR_RANGE;
    if (frame_count)
        *frame_count = frames;
    if (sample_count)
        *sample_count = done;
    return ZFLAC_OK;
}

int zflac_decode(const uint8_t *src, size_t n, int32_t *pcm, size_t pcm_cap,
                 zflac_info *info, uint32_t *frame_count, uint64_t *sample_count)
{
    size_t off = 0;
    int st;

    zf_clear(info, frame_count, sample_count);
    st = zf_args(src, n, pcm, pcm_cap, info);
    if (st)
        return st;
    st = zf_stream(src, n, info, &off);
    if (st) {
        zf_clear(info, frame_count, sample_count);
        return st;
    }
    st = zf_frames(src, n, off, pcm, pcm_cap, info, frame_count, sample_count);
    if (st) {
        zf_clear(info, frame_count, sample_count);
        return st;
    }
    return ZFLAC_OK;
}

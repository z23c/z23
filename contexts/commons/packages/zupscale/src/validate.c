/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

size_t zup_history_required_floats(uint32_t w, uint32_t h)
{
    if (!w || !h || w > SIZE_MAX / sizeof(float) / ZUP_STRIDE / h)
        return 0;
    return (size_t)w * h * ZUP_STRIDE;
}

bool zup_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    const uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < a_bytes : x - y < b_bytes;
}

bool zup_float_range(const float *data, size_t count, double lo, double hi)
{
    for (size_t i = 0; i < count; ++i) {
        if (!(data[i] >= lo && data[i] <= hi))
            return false;
    }
    return true;
}

static enum zcontract_err dimensions(const struct zup_config *cfg)
{
    if (!cfg->src_w || !cfg->src_h || !cfg->dst_w || !cfg->dst_h)
        return ZCONTRACT_INVALID_ARG;
    if (cfg->src_w > cfg->dst_w || cfg->src_h > cfg->dst_h ||
        cfg->dst_w > 4ull * cfg->src_w || cfg->dst_h > 4ull * cfg->src_h)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zup_history_required_floats(cfg->dst_w, cfg->dst_h))
        return ZCONTRACT_CAPACITY;
    return ZCONTRACT_OK;
}

static bool finite_motion(const float *motion, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!isfinite(motion[i]))
            return false;
    }
    return true;
}

enum zcontract_err zup_validate_depth_motion(const struct zup_config *cfg,
                                             const struct zup_frame_io *io)
{
    if (!cfg || !io || !io->depth || !io->motion)
        return ZCONTRACT_INVALID_ARG;
    const enum zcontract_err err = dimensions(cfg);
    if (err != ZCONTRACT_OK)
        return err;
    const size_t n = (size_t)cfg->src_w * cfg->src_h;
    if (io->depth_capacity < n || io->motion_capacity < 2 * n)
        return ZCONTRACT_CAPACITY;
    if (!zup_float_range(io->depth, n, 0, 1) || !finite_motion(io->motion, 2 * n))
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

struct span { const void *data; size_t bytes; };

static bool distinct_outputs(const struct zup_config *cfg, const struct zup_frame_io *io,
                             const struct zup_stats *stats, size_t n, size_t h)
{
    const struct span read[] = {
        {cfg, sizeof(*cfg)}, {io, sizeof(*io)}, {io->rgb, 3 * n * sizeof(float)},
        {io->depth, n * sizeof(float)}, {io->motion, 2 * n * sizeof(float)},
        {io->reactive, io->reactive ? n * sizeof(float) : 0},
        {io->prev_history.data, io->prev_history.data ? h * sizeof(float) : 0},
    };
    const struct span write[] = {
        {io->next_history.data, h * sizeof(float)},
        {io->output, h / ZUP_STRIDE * 3 * sizeof(float)}, {stats, sizeof(*stats)},
    };
    for (size_t i = 0; i < sizeof(write) / sizeof(*write); ++i) {
        for (size_t j = 0; j < sizeof(read) / sizeof(*read); ++j) {
            if (read[j].bytes &&
                zup_overlap(write[i].data, write[i].bytes, read[j].data, read[j].bytes))
                return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (zup_overlap(write[i].data, write[i].bytes, write[j].data, write[j].bytes))
                return false;
        }
    }
    return true;
}

static bool valid_history(const float *p, size_t count)
{
    for (size_t i = 0; i < count; i += ZUP_STRIDE) {
        if (!zup_float_range(p + i, 1, 0, 1) ||
            !zup_float_range(p + i + 1, 1, -2, 2) ||
            !zup_float_range(p + i + 2, 1, -1, 1) ||
            !zup_float_range(p + i + ZUP_DEPTH, 1, 0, 1) ||
            !zup_float_range(p + i + ZUP_LOCK, 1, 0, ZUP_MAX_LOCK))
            return false;
    }
    return true;
}

static bool valid_options(const struct zup_config *cfg, const struct zup_frame_io *io)
{
    return cfg->depth_threshold >= 0 && cfg->depth_threshold <= 1 &&
           cfg->variance_gamma >= 0 && isfinite(cfg->variance_gamma) &&
           cfg->sharpness >= 0 && cfg->sharpness <= 1 &&
           io->jitter_x >= -0.5f && io->jitter_x < 0.5f &&
           io->jitter_y >= -0.5f && io->jitter_y < 0.5f;
}

static enum zcontract_err check_ptrs_and_caps(const struct zup_frame_io *io,
                                              const struct zup_stats *out, size_t n, size_t h)
{
    if (!out || !io->rgb || !io->output || !io->next_history.data)
        return ZCONTRACT_INVALID_ARG;
    if (!io->reset_history && !io->prev_history.data)
        return ZCONTRACT_INVALID_ARG;
    if (io->rgb_capacity < 3 * n || io->output_capacity < h / ZUP_STRIDE * 3 ||
        io->next_history.capacity < h)
        return ZCONTRACT_CAPACITY;
    if (io->prev_history.data && io->prev_history.capacity < h)
        return ZCONTRACT_CAPACITY;
    if (io->reactive && io->reactive_capacity < n)
        return ZCONTRACT_CAPACITY;
    return ZCONTRACT_OK;
}

static enum zcontract_err check_values(const struct zup_config *cfg,
                                       const struct zup_frame_io *io, size_t n, size_t h)
{
    if (!valid_options(cfg, io) || !zup_float_range(io->rgb, 3 * n, 0, ZUP_MAX_RGB))
        return ZCONTRACT_OUT_OF_RANGE;
    if (io->reactive && !zup_float_range(io->reactive, n, 0, 1))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!io->reset_history && !valid_history(io->prev_history.data, h))
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err zup_validate(const struct zup_config *cfg,
                                const struct zup_frame_io *io, struct zup_stats *out)
{
    enum zcontract_err err = zup_validate_depth_motion(cfg, io);
    if (err != ZCONTRACT_OK)
        return err;
    const size_t n = (size_t)cfg->src_w * cfg->src_h;
    const size_t h = zup_history_required_floats(cfg->dst_w, cfg->dst_h);
    err = check_ptrs_and_caps(io, out, n, h);
    if (err != ZCONTRACT_OK)
        return err;
    if (!distinct_outputs(cfg, io, out, n, h))
        return ZCONTRACT_INVALID_ARG;
    return check_values(cfg, io, n, h);
}

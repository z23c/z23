/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvfx_internal.h"

#include "zcontract/zcontract.h"

#include <math.h>

static enum zvfx_err quantize(double value, int64_t *out)
{
    if (!isfinite(value))
        return ZVFX_NONFINITE;
    if (value == 0.0) {
        *out = 0;
        return ZVFX_OK;
    }
    double scaled = value * 4096.0;
    if (!isfinite(scaled))
        return ZVFX_OUT_OF_RANGE;
    if (scaled >= 0x1p63 || scaled < -0x1p63)
        return ZVFX_OUT_OF_RANGE;
    int64_t result = scaled >= 0.0 ? (int64_t)floor(scaled + 0.5)
                                   : (int64_t)ceil(scaled - 0.5);
    *out = result == 0 ? 0 : result;
    return ZVFX_OK;
}

static void update_u64(struct zcontract_digest *digest, uint64_t value)
{
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (unsigned char)(value >> (i * 8));
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

static enum zvfx_err update_value(struct zcontract_digest *digest, double value)
{
    int64_t quantized;
    enum zvfx_err status = quantize(value, &quantized);
    if (status == ZVFX_OK)
        update_u64(digest, (uint64_t)quantized);
    return status;
}

static enum zvfx_err update_values(struct zcontract_digest *digest,
                                   const double *values, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        enum zvfx_err status = update_value(digest, values[i]);
        if (status != ZVFX_OK)
            return status;
    }
    return ZVFX_OK;
}

static enum zvfx_err update_particle(struct zcontract_digest *digest,
                                     const struct zvfx_particle *particle)
{
    const double dynamics[] = {particle->age, particle->lifetime, particle->size};
    enum zvfx_err status = update_values(digest, particle->position, 3);
    if (status == ZVFX_OK)
        status = update_values(digest, particle->velocity, 3);
    if (status == ZVFX_OK)
        status = update_values(digest, particle->color, 4);
    if (status == ZVFX_OK)
        status = update_values(digest, dynamics, 3);
    if (status == ZVFX_OK)
        update_u64(digest, particle->particle_id);
    return status;
}

static enum zvfx_err update_ribbon(struct zcontract_digest *digest,
                                   const struct zvfx_ribbon_pt *point)
{
    enum zvfx_err status = update_values(digest, point->position, 3);
    if (status == ZVFX_OK)
        status = update_values(digest, point->color, 4);
    if (status == ZVFX_OK)
        status = update_value(digest, point->size);
    if (status == ZVFX_OK) {
        update_u64(digest, point->particle_id);
        update_u64(digest, point->sequence);
        update_u64(digest, point->node_index);
    }
    return status;
}

enum zvfx_err zvfx_state_digest(const struct zvfx_graph *graph,
                                uint64_t *out_digest)
{
    enum zvfx_err status = zvfx_graph_check(graph);
    if (status != ZVFX_OK)
        return status;
    if (!out_digest)
        return ZVFX_INVALID_ARG;
    status = zvfx_extra_disjoint(graph, out_digest, sizeof *out_digest);
    if (status != ZVFX_OK)
        return status;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    update_u64(&digest, graph->particle_count);
    for (uint32_t i = 0; i < graph->particle_count; ++i) {
        status = update_particle(&digest, &graph->particles[i]);
        if (status != ZVFX_OK)
            return status;
    }
    update_u64(&digest, graph->ribbon_count);
    for (uint32_t i = 0; i < graph->ribbon_count; ++i) {
        status = update_ribbon(&digest, &graph->ribbons[i]);
        if (status != ZVFX_OK)
            return status;
    }
    *out_digest = zcontract_digest_finish(&digest);
    return ZVFX_OK;
}

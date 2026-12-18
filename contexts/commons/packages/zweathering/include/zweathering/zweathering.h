/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZWEATHERING_H
#define ZWEATHERING_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZWTH_OK = 0,
    ZWTH_ERR_ARG = 1,
    ZWTH_ERR_DIM = 2,
    ZWTH_ERR_RANGE = 3,
    ZWTH_ERR_ALIAS = 4
};

enum {
    ZWTH_DIGEST_BYTES = 32
};

/* Caller-owned value types. Storage belongs to the caller. */

typedef struct ZwthCrackParams {
    uint64_t seed;
    uint32_t cells;
    float crack_width;
    float jaggedness;
    float depth;
    float origin_u;
    float origin_v;
} ZwthCrackParams;

typedef struct ZwthStainParams {
    uint64_t seed;
    float gravity;
    float streak;
    float moisture_gain;
    float crevice_gain;
    float scratch_length;
    float scratch_width;
    float scratch_angle;
    uint32_t scratch_count;
} ZwthStainParams;

typedef struct ZwthPbrIn {
    const float *albedo;
    const float *roughness;
    const float *metallic;
    const float *normal;
    const float *cracks;
    const float *stains;
    const float *rust;
    const float *scratches;
    uint32_t width;
    uint32_t height;
} ZwthPbrIn;

typedef struct ZwthPbrOut {
    float *albedo;
    float *roughness;
    float *metallic;
    float *normal;
    uint32_t width;
    uint32_t height;
} ZwthPbrOut;

int zwth_cracks(const ZwthCrackParams *params, uint32_t width, uint32_t height,
                float *mask);

int zwth_water_stains(const ZwthStainParams *params, const float *height_mask,
                      uint32_t width, uint32_t height, float *stain);

int zwth_rust(const ZwthStainParams *params, const float *moisture,
              const float *ao, const float *curvature, uint32_t width,
              uint32_t height, float *rust);

int zwth_scratches(const ZwthStainParams *params, uint32_t width,
                   uint32_t height, float *mask);

int zwth_compose(const ZwthPbrIn *in, ZwthPbrOut *out,
                 uint8_t digest[ZWTH_DIGEST_BYTES]);

int zwth_digest(const void *bytes, size_t len, uint8_t out[ZWTH_DIGEST_BYTES]);

#endif

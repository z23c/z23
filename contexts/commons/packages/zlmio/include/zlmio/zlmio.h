// SPDX-License-Identifier: Apache-2.0
#ifndef ZLMIO_H
#define ZLMIO_H

#include <stddef.h>
#include <stdint.h>

enum { ZLMI_HEADER = 108, ZLMI_RGB9E5 = 1, ZLMI_FP16, ZLMI_FP32 };

typedef struct {
    uint32_t format, atlas_w, atlas_h, tile_x, tile_y, tile_w, tile_h, sample_count;
    uint8_t world_root[32];
} zlmi_tile;

uint16_t zlmi_half(float value);
float zlmi_float(uint16_t half);
uint32_t zlmi_pack(const float rgb[3]);
void zlmi_unpack(uint32_t word, float rgb[3]);

// Separate buffers. Counts are floats. Size and encode return zero on error.
size_t zlmi_size(const zlmi_tile *tile);
size_t zlmi_encode(const zlmi_tile *tile, const float *rgb, size_t count,
                   uint8_t *dst, size_t capacity);
bool zlmi_decode(const uint8_t *src, size_t bytes, zlmi_tile *tile,
                 float *rgb, size_t capacity);

enum { ZLMI_BROKEN_TILE, ZLMI_CONCRETE_CHUNK, ZLMI_GRAVEL, ZLMI_PIPE_SCRAP };

typedef struct {
    float lo[3], hi[3], impact[3], spacing;
    uint64_t seed;
} zlmi_zone;

typedef struct {
    float pos[3], quat[4], scale[3];
    uint32_t kind, weathering_seed;
} zlmi_instance;

// Returns the populated prefix. Quaternion order is x,y,z,w.
size_t zlmi_scatter(const zlmi_zone *zone, zlmi_instance *out, size_t count);
void zlmi_digest(const zlmi_instance *items, size_t count, uint8_t digest[32]);

#endif

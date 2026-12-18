/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEXR_H
#define ZEXR_H

#include <stddef.h>
#include <stdint.h>

enum zexr_err {
    ZEXR_OK = 0,
    ZEXR_ERR_NULL = 1,
    ZEXR_ERR_RANGE = 2,
    ZEXR_ERR_FORMAT = 3,
    ZEXR_ERR_TRUNC = 4,
    ZEXR_ERR_OVERFLOW = 5,
    ZEXR_ERR_SMALL = 6,
    ZEXR_ERR_ALIAS = 7
};

enum zexr_pixel {
    ZEXR_HALF = 1,
    ZEXR_FLOAT = 2
};

enum zexr_ch {
    ZEXR_RGB = 3,
    ZEXR_RGBA = 4
};

/* Caller-owned image description. Windows are inclusive. */
struct zexr_view {
    int32_t data_x0;
    int32_t data_y0;
    int32_t data_x1;
    int32_t data_y1;
    int32_t disp_x0;
    int32_t disp_y0;
    int32_t disp_x1;
    int32_t disp_y1;
    uint8_t channels;
    uint8_t pixel;
    float pixel_aspect;
    float screen_cx;
    float screen_cy;
    float screen_width;
};

unsigned zexr_value(unsigned x);

uint32_t zexr_f16_to_f32_bits(uint16_t h);
uint16_t zexr_f32_to_f16_bits(uint32_t bits);
float zexr_f16_to_f32(uint16_t h);
uint16_t zexr_f32_to_f16(float x);

int zexr_view_init(struct zexr_view *v, int32_t width, int32_t height,
                   uint8_t channels, uint8_t pixel);

int zexr_encode(const float *pix, size_t pix_n, const struct zexr_view *view,
                uint8_t *out, size_t cap, size_t *out_len);

int zexr_decode(const uint8_t *in, size_t in_len, float *pix, size_t pix_n,
                struct zexr_view *view);

int zexr_probe(const uint8_t *in, size_t in_len, struct zexr_view *view);

const char *zexr_err_str(int err);

#endif

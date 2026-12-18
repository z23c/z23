/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPNGDEC_H
#define ZPNGDEC_H

#include <stddef.h>
#include <stdint.h>

/* PNG to RGBA8: bit depth 8, color types 0, 2, 3, 4 and 6, non-interlaced,
 * tRNS applied. No heap, no dependencies. The input, scratch and output
 * buffers and info must be disjoint. Overlap returns ZPNG_ERR_ARGUMENT;
 * clearing writable outputs also clears any input bytes they cover. */

#define ZPNG_MAX_DIM 16384u

typedef enum {
    ZPNG_OK = 0,
    ZPNG_ERR_ARGUMENT,
    ZPNG_ERR_SIGNATURE,
    ZPNG_ERR_CHUNK,       /* truncated, missing or misordered chunk */
    ZPNG_ERR_CRC,
    ZPNG_ERR_HEADER,      /* malformed IHDR */
    ZPNG_ERR_UNSUPPORTED, /* depth, color type, interlace, critical chunk */
    ZPNG_ERR_DIMENSION,   /* zero, above ZPNG_MAX_DIM, or size overflow */
    ZPNG_ERR_PALETTE,
    ZPNG_ERR_STREAM,      /* bad compressed wrapper, block or length */
    ZPNG_ERR_HUFFMAN,     /* invalid code table or code */
    ZPNG_ERR_ADLER,
    ZPNG_ERR_FILTER,
    ZPNG_ERR_SCRATCH,     /* scratch buffer too small */
    ZPNG_ERR_OUTPUT       /* RGBA buffer too small */
} zpng_status;

typedef struct {
    uint32_t width;
    uint32_t height;
    uint8_t color_type;
    size_t scratch_size; /* bytes of scratch that decoding needs */
    size_t rgba_size;    /* width * height * 4 */
} zpng_info;

/* Validates the chunk structure and every chunk CRC through IEND, without
 * inflating. On failure *info is all zero. */
zpng_status zpng_probe(const uint8_t *png, size_t png_len, zpng_info *info);

/* Writes info->rgba_size bytes of top-down, tightly packed RGBA8. On failure
 * *info, scratch[0..scratch_cap) and rgba[0..rgba_cap) are all zero. */
zpng_status zpng_decode_rgba8(const uint8_t *png, size_t png_len,
                              uint8_t *scratch, size_t scratch_cap,
                              uint8_t *rgba, size_t rgba_cap, zpng_info *info);

#endif

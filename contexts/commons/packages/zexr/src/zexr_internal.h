/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEXR_INTERNAL_H
#define ZEXR_INTERNAL_H

#include "zexr/zexr.h"

enum {
    ZEXR_MAGIC = 0x01312f76,
    ZEXR_VER = 2
};

struct zexr_wr {
    uint8_t *p;
    size_t cap;
    size_t i;
    int err;
};

struct zexr_rd { // hardening-ok: standalone zero-dep capsule cursor
    const uint8_t *p;
    size_t n;
    size_t i;
};

uint32_t zexr_f32_bits(float f);
float zexr_bits_f32(uint32_t bits);

void zexr_wr_bytes(struct zexr_wr *w, const void *s, size_t n);
void zexr_wr_u8(struct zexr_wr *w, uint8_t v);
void zexr_wr_u16(struct zexr_wr *w, uint16_t v);
void zexr_wr_u32(struct zexr_wr *w, uint32_t v);
void zexr_wr_u64(struct zexr_wr *w, uint64_t v);
void zexr_wr_i32(struct zexr_wr *w, int32_t v);

int zexr_rd_u8(struct zexr_rd *r, uint8_t *o);
int zexr_rd_u32(struct zexr_rd *r, uint32_t *o);
int zexr_rd_i32(struct zexr_rd *r, int32_t *o);

int zexr_box_span(int32_t a, int32_t b, uint32_t *span);
int zexr_row_bytes(uint32_t width, uint8_t ch, uint8_t pixel, uint32_t *row);
int zexr_float_count(uint32_t w, uint32_t h, uint8_t ch, uint64_t *n);
int zexr_overlap(const void *a, size_t an, const void *b, size_t bn);

int zexr_write_header(struct zexr_wr *w, const struct zexr_view *v);
int zexr_read_header(struct zexr_rd *r, struct zexr_view *v);

int zexr_write_body(struct zexr_wr *w, const float *pix, const struct zexr_view *v,
                    uint32_t width, uint32_t height, uint32_t row);
int zexr_load_body(const uint8_t *in, size_t n, size_t table, float *pix,
                   size_t pix_n, const struct zexr_view *v, uint32_t width,
                   uint32_t height, uint32_t row);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMP_INTERNAL_H
#define ZMP_INTERNAL_H

#include "zmeshpack/zmeshpack.h"

struct zmp_writer {
    uint8_t *data;
    size_t cap;
    size_t bit;
    int status;
};

int zmp_writer_open(struct zmp_writer *w, uint8_t *data, size_t cap);
int zmp_write_bits(struct zmp_writer *w, unsigned width, uint32_t value);
int zmp_write_u16(struct zmp_writer *w, uint16_t value);
int zmp_write_u32(struct zmp_writer *w, uint32_t value);
int zmp_write_f32(struct zmp_writer *w, float value);
int zmp_write_varint(struct zmp_writer *w, uint32_t value);
size_t zmp_writer_bytes(const struct zmp_writer *w);

int zmp_f_finite(float value);
float zmp_absf(float value);
float zmp_sqrtf(float value);
uint16_t zmp_unorm(float t);

uint32_t zmp_zigzag(int32_t value);
int32_t zmp_unzigzag(uint32_t value);
int zmp_step(uint32_t high, int32_t delta, uint32_t *index, uint32_t *next);
int zmp_ranges_overlap(const void *a, size_t a_n, const void *b, size_t b_n);

int zmp_box_ok(const struct zmp_aabb *box);
int zmp_index_walk(struct zmp_reader *r, uint32_t *idx, size_t count,
                   const uint32_t *limit);

#endif

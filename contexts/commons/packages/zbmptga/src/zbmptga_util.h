/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBMPTGA_UTIL_H
#define ZBMPTGA_UTIL_H

#include "zbmptga/zbmptga.h"

uint16_t zbt_le16(const uint8_t *p);
uint32_t zbt_le32(const uint8_t *p);
void zbt_w16(uint8_t *p, uint16_t v);
void zbt_w32(uint8_t *p, uint32_t v);
int zbt_overlap(const void *a, size_t na, const void *b, size_t nb);
int zbt_put(uint8_t *dst, size_t cap, size_t *at,
            const void *pix, size_t pix_n, const void *src, size_t n);
int zbt_pix_bytes(uint32_t w, uint32_t h, uint32_t ch, uint32_t *bytes);
int zbt_depth(int depth, uint32_t *ch);
int zbt_orient(int orient, int *top);
void zbt_pack(const uint8_t *src, uint32_t ch, uint8_t *dst);
void zbt_unpack(const uint8_t *src, uint32_t ch, uint8_t *dst);
size_t zbt_index(uint32_t i, uint32_t w, uint32_t h, int top);

#endif

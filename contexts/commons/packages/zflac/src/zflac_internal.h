/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFLAC_INTERNAL_H
#define ZFLAC_INTERNAL_H

#include "zflac/zflac.h"

typedef struct zf_rd { // hardening-ok: standalone codec needs a bounded bit cursor for unaligned fields
    const uint8_t *p;
    size_t n;
    size_t i;
    unsigned b;
    int err;
} zf_rd; // hardening-ok: alias for the same package-local bit cursor

typedef struct zf_hdr {
    uint64_t number;
    uint32_t block;
    uint32_t rate;
    uint32_t channels;
    uint32_t bps;
    uint32_t assign;
    int variable;
} zf_hdr;

void zf_rd_init(zf_rd *r, const uint8_t *p, size_t n, size_t off);
uint32_t zf_get(zf_rd *r, unsigned nbits);
int zf_align(zf_rd *r);
int32_t zf_sext(uint32_t u, unsigned bits);
uint8_t zf_crc8(const uint8_t *p, size_t n);
uint16_t zf_crc16(const uint8_t *p, size_t n);
int zf_utf8(zf_rd *r, uint64_t *out);
int zf_i64_add(int64_t a, int64_t b, int64_t *out);
int64_t zf_asr(int64_t v, unsigned n);
int zf_shl_ok(int64_t v, unsigned n, int64_t *out);

int zf_stream(const uint8_t *src, size_t n, zflac_info *info, size_t *off);
int zf_frame_header(zf_rd *r, const uint8_t *src, size_t frame_off,
                    const zflac_info *info, zf_hdr *h);
int zf_residuals(zf_rd *r, int32_t *base, uint32_t block, unsigned pred,
                 unsigned stride, unsigned ch);
int zf_subframe(zf_rd *r, int32_t *base, uint32_t block, unsigned bps,
                unsigned stride, unsigned ch);
unsigned zf_ch_bps(unsigned bps, unsigned assign, unsigned ch);
int zf_decor(int32_t *base, uint32_t block, unsigned channels, unsigned assign);
int zf_crc16_check(zf_rd *r, const uint8_t *src, size_t frame_off);
int zf_one_frame(const uint8_t *src, size_t n, size_t off,
                 const zflac_info *info, int32_t *pcm, size_t cap,
                 uint64_t done, uint32_t *got, size_t *used);

#endif

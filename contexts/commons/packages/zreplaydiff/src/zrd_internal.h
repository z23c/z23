/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRD_INTERNAL_H
#define ZRD_INTERNAL_H

#include "zreplaydiff/zreplaydiff.h"

void zrd_st_u16(uint8_t *p, uint16_t v);
void zrd_st_u32(uint8_t *p, uint32_t v);
void zrd_st_u64(uint8_t *p, uint64_t v);
uint16_t zrd_ld_u16(const uint8_t *p);
uint32_t zrd_ld_u32(const uint8_t *p);
uint64_t zrd_ld_u64(const uint8_t *p);

typedef struct zrd_hdr {
  uint32_t period, nin, nsnap, nobs;
  uint32_t in_off, snap_off, obs_off, end;
} zrd_hdr;

typedef struct zrd_icur {
  const uint8_t *p, *end;
  uint8_t prev[ZRD_FRAME];
  uint8_t cur[ZRD_FRAME];
  uint32_t left, tick, emitted, last_tick;
  int have_prev;
} zrd_icur;

zrd_status zrd_parse(const uint8_t *src, size_t len, zrd_hdr *h);
zrd_status zrd_in_open(const uint8_t *src, const zrd_hdr *h, zrd_icur *c);
zrd_status zrd_in_next(zrd_icur *c, zrd_input *out, int *got);
zrd_status zrd_snap_next(const uint8_t **p, const uint8_t *end, zrd_snap *s,
                         uint8_t *store, size_t *used, size_t store_cap);
zrd_status zrd_obs_rows(const zrd_obs *rows, uint32_t n);
zrd_status zrd_obs_check(const uint8_t *base, uint32_t n);
void zrd_obs_load(const uint8_t *rec, zrd_obs *o);
int zrd_overlap(const void *a, size_t an, const void *b, size_t bn);

#endif

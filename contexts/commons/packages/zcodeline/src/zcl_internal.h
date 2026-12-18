/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCL_INTERNAL_H
#define ZCL_INTERNAL_H

#include "zcodeline/zcodeline.h"

#include <stddef.h>
#include <stdint.h>

bool zcl_span_overlap(const void *a, size_t a_n, const void *b, size_t b_n);
bool zcl_mul_size(uint32_t n, size_t elem, size_t *out);
bool zcl_alias_ledger(const struct zcl_ledger *l, const void *p, size_t n);

void zcl_store_u16(uint8_t *p, uint16_t v);
void zcl_store_u32(uint8_t *p, uint32_t v);
void zcl_store_u64(uint8_t *p, uint64_t v);
uint16_t zcl_load_u16(const uint8_t *p);
uint32_t zcl_load_u32(const uint8_t *p);
uint64_t zcl_load_u64(const uint8_t *p);

bool zcl_rec_ok(const struct zcl_line_rec *r);
/* 1 alive at now, 0 dead at now, -1 corrupt, -2 not born yet. */
int zcl_at_now(const struct zcl_line_rec *r, uint64_t now);
bool zcl_ids_unique(const struct zcl_line_rec *recs, uint32_t n);
uint32_t zcl_sat_u32(uint32_t a, uint32_t b);
double zcl_fragility(const struct zcl_line_rec *r);
bool zcl_fnv2(const void *a, size_t a_n, const void *b, size_t b_n,
              uint64_t *out);

#endif

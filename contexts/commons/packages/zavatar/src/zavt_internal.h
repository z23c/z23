/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Private helpers shared by the zavatar translation units. */
#ifndef ZAVT_INTERNAL_H
#define ZAVT_INTERNAL_H

#include "zavatar/zavatar.h"

/* Finite and not negative zero. */
bool zavt_canonical(double value);
/* Canonical and inside [low, high]. */
bool zavt_in_range(double value, double low, double high);
/* Non-null 32-byte root with at least one nonzero byte. */
bool zavt_root_ok(const uint8_t *root);
bool zavt_overlaps(const void *a, size_t a_len, const void *b, size_t b_len);

/* Little-endian wire primitives. */
void zavt_put_u32(uint8_t *out, uint32_t value);
void zavt_put_u64(uint8_t *out, uint64_t value);
void zavt_put_double(uint8_t *out, double value);
uint32_t zavt_get_u32(const uint8_t *bytes);
uint64_t zavt_get_u64(const uint8_t *bytes);
double zavt_get_double(const uint8_t *bytes);

/* FNV-1a-64; zavt_fnv1a64 starts from the standard offset basis. */
uint64_t zavt_fnv1a64_from(uint64_t hash, const uint8_t *bytes, size_t len);
uint64_t zavt_fnv1a64(const uint8_t *bytes, size_t len);

bool zavt_quat_unit(const struct zavt_quat *q);
bool zavt_attachment_ok(const struct zavt_attachment *attachment);

#endif

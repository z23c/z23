/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNETSESS_INTERNAL_H
#define ZNETSESS_INTERNAL_H

#include "znetsess/znetsess.h"

bool zns_vec_ok(struct znetsess_vec3 value);
bool zns_entity_ok(const struct znetsess_entity *entity);
bool zns_overlap(const void *a, size_t a_size, const void *b, size_t b_size);
bool zns_storage_size(const void *storage, size_t count, size_t stride,
                      size_t *bytes);
void zns_put16(uint8_t *out, uint16_t value);
void zns_put32(uint8_t *out, uint32_t value);
void zns_put64(uint8_t *out, uint64_t value);
uint16_t zns_get16(const uint8_t *bytes);
uint32_t zns_get32(const uint8_t *bytes);
uint64_t zns_get64(const uint8_t *bytes);
void zns_put_float(uint8_t *out, float value);
float zns_get_float(const uint8_t *bytes);
uint64_t zns_hash_bytes(uint64_t hash, const uint8_t *bytes, size_t size);
void zns_hash_u32(uint64_t *hash, uint32_t value);
void zns_hash_u64(uint64_t *hash, uint64_t value);
void zns_hash_float(uint64_t *hash, float value);
void zns_hash_entity(uint64_t *hash, const struct znetsess_entity *entity);
bool zns_authority_ok(const struct znetsess_authority *authority);
bool zns_snapshot_ok(const struct znetsess_snapshot_ring *ring);
bool zns_prediction_ok(const struct znetsess_prediction *prediction);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEDITDIFF_INTERNAL_H
#define ZEDITDIFF_INTERNAL_H

#include "zeditdiff/zeditdiff.h"

struct zed_writer {
    char *buf;
    size_t capacity;
    size_t needed;
    size_t used;
    bool overflow;
};

bool zed_alias(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
bool zed_text_valid(const char *text, size_t capacity, bool allow_empty);
enum zcontract_err zed_entity_valid(const struct zed_entity *entity);
enum zcontract_err zed_world_valid(const struct zed_world *world);
enum zcontract_err zed_epsilon_valid(const struct zed_epsilon *epsilon);
const struct zed_entity *zed_find_entity(const struct zed_world *world,
                                         uint64_t id);
struct zed_entity *zed_find_entity_mut(struct zed_world *world, uint64_t id);
const struct zed_property *zed_find_prop(const struct zed_entity *entity,
                                         const char *key);
struct zed_property *zed_find_prop_mut(struct zed_entity *entity,
                                       const char *key);
bool zed_property_equal(const struct zed_property *a,
                        const struct zed_property *b);
bool zed_transform_equal(const struct zed_transform *a,
                         const struct zed_transform *b);
bool zed_transform_changed(const struct zed_transform *before,
                           const struct zed_transform *after,
                           const struct zed_epsilon *epsilon);
bool zed_metadata_equal(const struct zed_entity *a,
                        const struct zed_entity *b);
bool zed_entity_equal(const struct zed_entity *a, const struct zed_entity *b);
void zed_sort_props(struct zed_entity *entity);
int zed_op_order(const struct zed_op *a, const struct zed_op *b);
enum zcontract_err zed_op_valid(const struct zed_op *op);
enum zcontract_err zed_diff_valid(const struct zed_diff *diff,
                                  bool require_complete);
const char *zed_op_name(enum zed_op_kind kind);

void zed_hash_u8(struct zcontract_digest *digest, uint8_t value);
void zed_hash_u32(struct zcontract_digest *digest, uint32_t value);
void zed_hash_u64(struct zcontract_digest *digest, uint64_t value);
void zed_hash_double(struct zcontract_digest *digest, double value);
void zed_hash_text(struct zcontract_digest *digest, const char *text);
void zed_hash_property(struct zcontract_digest *digest,
                       const struct zed_property *property);
void zed_hash_entity(struct zcontract_digest *digest,
                     const struct zed_entity *entity);
void zed_hash_op(struct zcontract_digest *digest, const struct zed_op *op);
uint64_t zed_ops_digest(const struct zed_op *ops, size_t count);

void zed_writer_text(struct zed_writer *writer, const char *text);
void zed_writer_bytes(struct zed_writer *writer, const char *bytes, size_t len,
                      bool atomic);
void zed_writer_char(struct zed_writer *writer, char value);
void zed_writer_size(struct zed_writer *writer, size_t value);
void zed_writer_u64(struct zed_writer *writer, uint64_t value);
void zed_writer_i64(struct zed_writer *writer, int64_t value);
void zed_writer_double(struct zed_writer *writer, double value, int precision);
void zed_writer_json_string(struct zed_writer *writer, const char *text);
void zed_writer_finish(struct zed_writer *writer);
void zed_writer_hex64(struct zed_writer *writer, uint64_t value);
enum zcontract_err zed_format_validate(const struct zed_diff *diff,
                                       const char *buf, size_t capacity,
                                       const size_t *needed_len);

#endif

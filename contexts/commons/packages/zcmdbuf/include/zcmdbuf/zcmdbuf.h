/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCMDBUF_H
#define ZCMDBUF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZCMDBUF_PACKET_SIZE = 32u,
    ZCMDBUF_PACKET_ARGS = 7u,
    ZCMDBUF_DESC_SET_COUNT = 4u,
    ZCMDBUF_DEPTH_MAX = 8388607u,
    ZCMDBUF_INDIRECT_RECORD_SIZE = 16u,
    ZCMDBUF_INDEXED_INDIRECT_RECORD_SIZE = 20u
};

typedef enum zcmdbuf_opcode {
    ZCMDBUF_OP_BEGIN_PASS = 1,
    ZCMDBUF_OP_BIND_PIPELINE = 2,
    ZCMDBUF_OP_BIND_DESC_SET = 3,
    ZCMDBUF_OP_BIND_VB = 4,
    ZCMDBUF_OP_BIND_IB = 5,
    ZCMDBUF_OP_SET_SCISSOR = 6,
    ZCMDBUF_OP_DRAW_INDEXED = 7,
    ZCMDBUF_OP_DRAW_INDIRECT = 8,
    ZCMDBUF_OP_DISPATCH = 9,
    ZCMDBUF_OP_BARRIER = 10,
    ZCMDBUF_OP_END_PASS = 11,
    ZCMDBUF_OP_DRAW_INDEXED_INDIRECT = 12
} zcmdbuf_opcode;

typedef enum zcmdbuf_result {
    ZCMDBUF_OK = 0,
    ZCMDBUF_ERROR_NULL,
    ZCMDBUF_ERROR_ALIAS,
    ZCMDBUF_ERROR_SIZE,
    ZCMDBUF_ERROR_FULL,
    ZCMDBUF_ERROR_OPCODE,
    ZCMDBUF_ERROR_ARGUMENT,
    ZCMDBUF_ERROR_TRUNCATED,
    ZCMDBUF_ERROR_PASS_NESTED,
    ZCMDBUF_ERROR_PASS_UNCLOSED,
    ZCMDBUF_ERROR_PASS_REQUIRED,
    ZCMDBUF_ERROR_PASS_END,
    ZCMDBUF_ERROR_DRAW_OUTSIDE,
    ZCMDBUF_ERROR_DISPATCH_INSIDE,
    ZCMDBUF_ERROR_PIPELINE_UNBOUND,
    ZCMDBUF_ERROR_INDEX_UNBOUND,
    ZCMDBUF_ERROR_BUFFER_BOUNDS,
    ZCMDBUF_ERROR_OVERFLOW,
    ZCMDBUF_RESULT_COUNT
} zcmdbuf_result;

typedef struct zcmdbuf_key_fields {
    uint8_t pass_layer;
    uint8_t transparency_mode;
    uint16_t pipeline_id;
    uint16_t material_id;
    uint32_t depth;
} zcmdbuf_key_fields;

typedef struct zcmdbuf_draw {
    uint64_t key;
    uint64_t draw_id;
} zcmdbuf_draw;

typedef struct zcmdbuf_packet {
    zcmdbuf_opcode opcode;
    uint32_t args[ZCMDBUF_PACKET_ARGS];
} zcmdbuf_packet;

typedef struct zcmdbuf_binding {
    uint32_t size;
    uint32_t offset;
    uint32_t stride;
    bool bound;
} zcmdbuf_binding;

typedef struct zcmdbuf_state {
    bool in_pass;
    uint32_t pass_id;
    bool pipeline_bound;
    uint32_t pipeline_id;
    uint32_t desc_bound_mask;
    uint32_t desc_ids[ZCMDBUF_DESC_SET_COUNT];
    zcmdbuf_binding vb;
    zcmdbuf_binding ib;
    bool scissor_bound;
    uint32_t scissor[4];
} zcmdbuf_state;

typedef struct zcmdbuf_stats {
    uint64_t requested;
    uint64_t emitted;
    uint64_t pipeline_elided;
    uint64_t descriptor_elided;
    uint64_t scissor_elided;
    uint64_t saved_bytes;
} zcmdbuf_stats;

typedef struct zcmdbuf_encoder {
    uint8_t *storage;
    size_t capacity;
    size_t length;
    zcmdbuf_result error;
    zcmdbuf_state state;
    zcmdbuf_stats stats;
} zcmdbuf_encoder;

typedef struct zcmdbuf_validation {
    size_t packet_index;
    size_t byte_offset;
    zcmdbuf_opcode opcode;
} zcmdbuf_validation;

/* Depth is a 23-bit view distance, with zero nearest. Opaque keys place
 * pipeline, material, then depth below pass and mode. Translucent keys place
 * inverted depth first, then pipeline and material. */
bool zcmdbuf_key_encode(const zcmdbuf_key_fields *fields, uint64_t *key);
bool zcmdbuf_key_decode(uint64_t key, zcmdbuf_key_fields *fields);
bool zcmdbuf_depth_quantize(double unit_depth, uint32_t *depth);

/* Stable least-significant-digit radix sort. Scratch holds count records and
 * must not overlap draws. Equal keys retain their input order. */
bool zcmdbuf_sort_draws(zcmdbuf_draw *draws, size_t count,
                        zcmdbuf_draw *scratch);

/* Packets have one opcode byte, three zero bytes, and seven little-endian
 * words. Unused words are zero. Argument counts by opcode are:
 * 1,1,2,3,3,4,3,4,3,3,0,4 in enum order. */
bool zcmdbuf_packet_write(uint8_t out[ZCMDBUF_PACKET_SIZE],
                          zcmdbuf_opcode opcode, const uint32_t *args,
                          size_t arg_count);
bool zcmdbuf_packet_read(const uint8_t packet[ZCMDBUF_PACKET_SIZE],
                         zcmdbuf_packet *out);

/* BIND_VB words are size, offset, stride. BIND_IB words are size, offset,
 * index width (2 or 4). DRAW_INDEXED words are index count, first index,
 * instance count. DRAW_INDIRECT words are buffer size, offset, draw count,
 * stride. DRAW_INDIRECT uses 16-byte records. DRAW_INDEXED_INDIRECT uses
 * the same words with 20-byte records, defaults a zero stride to 20, and
 * requires an index binding. Nonzero strides may include padding. */
zcmdbuf_result zcmdbuf_encoder_init(zcmdbuf_encoder *encoder,
                                    void *storage, size_t capacity);
zcmdbuf_result zcmdbuf_encoder_emit(zcmdbuf_encoder *encoder,
                                    zcmdbuf_opcode opcode,
                                    const uint32_t *args, size_t arg_count);
zcmdbuf_result zcmdbuf_encoder_finish(const zcmdbuf_encoder *encoder);
bool zcmdbuf_encoder_stats(const zcmdbuf_encoder *encoder,
                           zcmdbuf_stats *stats);

/* Validation is independent of encoder state and checks the complete walk. */
zcmdbuf_result zcmdbuf_validate(const void *stream, size_t length,
                                zcmdbuf_validation *report);

bool zcmdbuf_digest(const void *stream, size_t length, uint64_t *digest);
const char *zcmdbuf_status_string(zcmdbuf_result result);

#ifdef __cplusplus
}
#endif

#endif

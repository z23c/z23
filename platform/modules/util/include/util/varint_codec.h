/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Canonical variable-width integers and bounded, zero-copy byte frames.
 * CompactSize uses Bitcoin's discriminator and little-endian payload;
 * sleb128_zigzag is ZigZag followed by ULEB128, not signed LEB128.
 */
#ifndef ZCL_UTIL_VARINT_CODEC_H
#define ZCL_UTIL_VARINT_CODEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* All pointer arguments are required except payload for an empty write.
 * Failed operations leave destination bytes and every output unchanged.
 * Decoders consume one canonical value and permit following bytes.
 * Buffers and scalar output objects must not overlap. */
size_t zcl_compact_size_encoded_len(uint64_t value);
bool zcl_compact_size_encode(uint64_t value, uint8_t *out, size_t cap,
                             size_t *written_out);
bool zcl_compact_size_decode(const uint8_t *in, size_t len,
                             uint64_t *value_out, size_t *consumed_out);
bool zcl_compact_size_decode_bounded(const uint8_t *in, size_t len,
                                     uint64_t max_value, uint64_t *value_out,
                                     size_t *consumed_out);
size_t zcl_uleb128_encoded_len(uint64_t value);
bool zcl_uleb128_encode(uint64_t value, uint8_t *out, size_t cap,
                        size_t *written_out);
bool zcl_uleb128_decode(const uint8_t *in, size_t len,
                        uint64_t *value_out, size_t *consumed_out);
uint64_t zcl_zigzag_encode64(int64_t value);
int64_t zcl_zigzag_decode64(uint64_t value);
size_t zcl_sleb128_zigzag_encoded_len(int64_t value);
bool zcl_sleb128_zigzag_encode(int64_t value, uint8_t *out, size_t cap,
                               size_t *written_out);
bool zcl_sleb128_zigzag_decode(const uint8_t *in, size_t len,
                               int64_t *value_out, size_t *consumed_out);

/* CompactSize length prefix followed by payload bytes. Read returns a view
 * into in (including for an empty payload); the caller retains ownership.
 * A write payload may overlap out: bytes are moved before the prefix write. */
bool zcl_varint_write_bytes(const uint8_t *payload, size_t payload_len,
                            uint8_t *out, size_t cap, size_t *written_out);
bool zcl_varint_read_bytes(const uint8_t *in, size_t len,
                           size_t max_payload_len, const uint8_t **payload_out,
                           size_t *payload_len_out, size_t *consumed_out);
#endif

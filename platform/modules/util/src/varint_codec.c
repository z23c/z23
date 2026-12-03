/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Shared canonical integer codecs: validate into locals, then publish results.
 * No allocation or host-endian assumptions enter these wire formats.
 */
#include "util/varint_codec.h"
#include "base/serialize_le.h"

#include <string.h>

size_t zcl_compact_size_encoded_len(uint64_t value)
{
    if (value < 253) return 1;
    if (value <= UINT16_MAX) return 3;
    if (value <= UINT32_MAX) return 5;
    return 9;
}

bool zcl_compact_size_encode(uint64_t value, uint8_t *out, size_t cap,
                             size_t *written_out)
{
    size_t n = zcl_compact_size_encoded_len(value);
    if (!out || !written_out || cap < n) return false;
    switch (n) {
    case 1: out[0] = (uint8_t)value; break;
    case 3: out[0] = 253; zcl_write_u16_le(out + 1, (uint16_t)value); break;
    case 5: out[0] = 254; zcl_write_u32_le(out + 1, (uint32_t)value); break;
    default: out[0] = 255; zcl_write_u64_le(out + 1, value); break;
    }
    *written_out = n;
    return true;
}

/* Caller has already validated the discriminator's complete byte span. */
static uint64_t compact_size_payload(const uint8_t *in, size_t n)
{
    switch (n) {
    case 3: return zcl_read_u16_le(in + 1);
    case 5: return zcl_read_u32_le(in + 1);
    case 9: return zcl_read_u64_le(in + 1);
    default: return in[0];
    }
}

bool zcl_compact_size_decode_bounded(const uint8_t *in, size_t len,
                                     uint64_t max_value, uint64_t *value_out,
                                     size_t *consumed_out)
{
    if (!in || !value_out || !consumed_out || len == 0) return false;
    /* Tags 253/254/255 have 2/4/8 payload bytes. */
    size_t n = in[0] < 253 ? 1 : ((size_t)1 << (in[0] - 252)) + 1;
    if (len < n) return false;
    uint64_t value = compact_size_payload(in, n);
    if (zcl_compact_size_encoded_len(value) != n || value > max_value) return false;
    *value_out = value;
    *consumed_out = n;
    return true;
}

bool zcl_compact_size_decode(const uint8_t *in, size_t len,
                             uint64_t *value_out, size_t *consumed_out)
{
    return zcl_compact_size_decode_bounded(in, len, UINT64_MAX,
                                           value_out, consumed_out);
}

size_t zcl_uleb128_encoded_len(uint64_t value)
{
    size_t n = 1;
    while (value >= 128) { value >>= 7; ++n; }
    return n;
}

bool zcl_uleb128_encode(uint64_t value, uint8_t *out, size_t cap,
                        size_t *written_out)
{
    size_t n = zcl_uleb128_encoded_len(value);
    if (!out || !written_out || cap < n) return false;
    size_t i = 0;
    do {
        uint8_t byte = (uint8_t)(value & 127);
        value >>= 7;
        if (value != 0) byte |= 128;
        out[i++] = byte;
    } while (value != 0);
    *written_out = n;
    return true;
}

bool zcl_uleb128_decode(const uint8_t *in, size_t len,
                        uint64_t *value_out, size_t *consumed_out)
{
    if (!in || !value_out || !consumed_out) return false;
    uint64_t value = 0;
    size_t limit = len < 10 ? len : 10;
    for (size_t i = 0; i < limit; ++i) {
        uint8_t byte = in[i];
        /* The tenth byte has exactly one available payload bit. */
        if (i == 9 && byte > 1) return false;
        value |= (uint64_t)(byte & 127) << (7 * i);
        if ((byte & 128) != 0) continue;
        if (zcl_uleb128_encoded_len(value) != i + 1) return false;
        *value_out = value;
        *consumed_out = i + 1;
        return true;
    }
    return false;
}

uint64_t zcl_zigzag_encode64(int64_t value)
{
    return ((uint64_t)value << 1) ^ (UINT64_C(0) - (uint64_t)(value < 0));
}

int64_t zcl_zigzag_decode64(uint64_t value)
{
    return (int64_t)((value >> 1) ^ (UINT64_C(0) - (value & 1)));
}

size_t zcl_sleb128_zigzag_encoded_len(int64_t value)
{
    return zcl_uleb128_encoded_len(zcl_zigzag_encode64(value));
}

bool zcl_sleb128_zigzag_encode(int64_t value, uint8_t *out, size_t cap,
                               size_t *written_out)
{
    return zcl_uleb128_encode(zcl_zigzag_encode64(value), out, cap, written_out);
}

bool zcl_sleb128_zigzag_decode(const uint8_t *in, size_t len,
                               int64_t *value_out, size_t *consumed_out)
{
    uint64_t value;
    size_t consumed;
    if (!value_out || !consumed_out) return false;
    if (!zcl_uleb128_decode(in, len, &value, &consumed)) return false;
    *value_out = zcl_zigzag_decode64(value);
    *consumed_out = consumed;
    return true;
}

bool zcl_varint_write_bytes(const uint8_t *payload, size_t payload_len,
                            uint8_t *out, size_t cap, size_t *written_out)
{
    if (!out || !written_out || (!payload && payload_len != 0)) return false;
    size_t prefix = zcl_compact_size_encoded_len((uint64_t)payload_len);
    if (prefix > cap || payload_len > cap - prefix) return false;
    if (payload_len != 0) memmove(out + prefix, payload, payload_len);
    size_t encoded;
    /* Capacity and required pointers were checked before the first write. */
    if (!zcl_compact_size_encode((uint64_t)payload_len, out, cap, &encoded))
        return false;
    *written_out = prefix + payload_len;
    return true;
}

bool zcl_varint_read_bytes(const uint8_t *in, size_t len,
                           size_t max_payload_len, const uint8_t **payload_out,
                           size_t *payload_len_out, size_t *consumed_out)
{
    uint64_t payload_len;
    size_t prefix;
    if (!payload_out || !payload_len_out || !consumed_out) return false;
    if (!zcl_compact_size_decode_bounded(in, len, (uint64_t)max_payload_len,
                                         &payload_len, &prefix)) return false;
    if (payload_len > len - prefix) return false;
    *payload_out = in + prefix;
    *payload_len_out = (size_t)payload_len;
    *consumed_out = prefix + (size_t)payload_len;
    return true;
}

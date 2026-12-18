/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcmdbuf_internal.h"

#include <string.h>

#define ZCMDBUF_DEPTH_MASK UINT64_C(0x7fffff)
#define ZCMDBUF_U16_MASK UINT64_C(0xffff)

bool zcmdbuf_ranges_overlap(const void *a, size_t a_size,
                            const void *b, size_t b_size)
{
    uintptr_t ap = (uintptr_t)a;
    uintptr_t bp = (uintptr_t)b;
    if (a_size == 0u || b_size == 0u) return false;
    if (ap > UINTPTR_MAX - a_size || bp > UINTPTR_MAX - b_size) return true;
    return ap < bp + b_size && bp < ap + a_size;
}

bool zcmdbuf_key_encode(const zcmdbuf_key_fields *fields, uint64_t *key)
{
    uint64_t head;
    uint64_t tail;
    if (fields == NULL || key == NULL) return false;
    if (fields->transparency_mode > 1u || fields->depth > ZCMDBUF_DEPTH_MAX)
        return false;
    head = ((uint64_t)fields->pass_layer << 56) |
           ((uint64_t)fields->transparency_mode << 55);
    if (fields->transparency_mode == 0u) {
        tail = ((uint64_t)fields->pipeline_id << 39) |
               ((uint64_t)fields->material_id << 23) | fields->depth;
    } else {
        tail = ((uint64_t)(ZCMDBUF_DEPTH_MAX - fields->depth) << 32) |
               ((uint64_t)fields->pipeline_id << 16) | fields->material_id;
    }
    *key = head | tail;
    return true;
}

bool zcmdbuf_key_decode(uint64_t key, zcmdbuf_key_fields *fields)
{
    zcmdbuf_key_fields decoded;
    if (fields == NULL) return false;
    decoded.pass_layer = (uint8_t)(key >> 56);
    decoded.transparency_mode = (uint8_t)((key >> 55) & 1u);
    if (decoded.transparency_mode == 0u) {
        decoded.pipeline_id = (uint16_t)((key >> 39) & ZCMDBUF_U16_MASK);
        decoded.material_id = (uint16_t)((key >> 23) & ZCMDBUF_U16_MASK);
        decoded.depth = (uint32_t)(key & ZCMDBUF_DEPTH_MASK);
    } else {
        uint64_t inverted = (key >> 32) & ZCMDBUF_DEPTH_MASK;
        decoded.pipeline_id = (uint16_t)((key >> 16) & ZCMDBUF_U16_MASK);
        decoded.material_id = (uint16_t)(key & ZCMDBUF_U16_MASK);
        decoded.depth = ZCMDBUF_DEPTH_MAX - (uint32_t)inverted;
    }
    *fields = decoded;
    return true;
}

bool zcmdbuf_depth_quantize(double unit_depth, uint32_t *depth)
{
    if (depth == NULL) return false;
    if (!(unit_depth >= 0.0 && unit_depth <= 1.0)) return false;
    if (unit_depth == 1.0) {
        *depth = ZCMDBUF_DEPTH_MAX;
    } else {
        *depth = (uint32_t)(unit_depth * (double)ZCMDBUF_DEPTH_MAX + 0.5);
    }
    return true;
}

bool zcmdbuf_sort_draws(zcmdbuf_draw *draws, size_t count,
                        zcmdbuf_draw *scratch)
{
    size_t bytes;
    unsigned shift;
    if (count == 0u) return true;
    if (draws == NULL) return false;
    if (count == 1u) return true;
    if (scratch == NULL || count > SIZE_MAX / sizeof(*draws)) return false;
    bytes = count * sizeof(*draws);
    if (zcmdbuf_ranges_overlap(draws, bytes, scratch, bytes)) return false;
    for (shift = 0u; shift < 64u; shift += 8u) {
        size_t counts[256] = {0};
        size_t i;
        size_t total = 0u;
        for (i = 0u; i < count; ++i)
            ++counts[(draws[i].key >> shift) & UINT64_C(0xff)];
        for (i = 0u; i < 256u; ++i) {
            size_t frequency = counts[i];
            counts[i] = total;
            total += frequency;
        }
        for (i = 0u; i < count; ++i) {
            size_t digit = (size_t)((draws[i].key >> shift) & UINT64_C(0xff));
            scratch[counts[digit]++] = draws[i];
        }
        memcpy(draws, scratch, bytes);
    }
    return true;
}

bool zcmdbuf_digest(const void *stream, size_t length, uint64_t *digest)
{
    const uint8_t *bytes = stream;
    uint64_t value = UINT64_C(14695981039346656037);
    size_t i;
    if (digest == NULL || (stream == NULL && length != 0u)) return false;
    for (i = 0u; i < length; ++i) {
        value ^= bytes[i];
        value *= UINT64_C(1099511628211);
    }
    *digest = value;
    return true;
}

const char *zcmdbuf_status_string(zcmdbuf_result result)
{
    static const char *const names[ZCMDBUF_RESULT_COUNT] = {
        "ok", "null", "alias", "size", "full", "opcode", "argument",
        "truncated", "nested pass", "unclosed pass", "pass required",
        "pass end", "draw outside pass", "dispatch inside pass",
        "pipeline unbound", "index buffer unbound", "buffer bounds",
        "overflow"
    };
    if ((unsigned)result >= (unsigned)ZCMDBUF_RESULT_COUNT) return "unknown";
    return names[result];
}

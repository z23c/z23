/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCMDBUF_INTERNAL_H
#define ZCMDBUF_INTERNAL_H

#include "zcmdbuf/zcmdbuf.h"

size_t zcmdbuf_opcode_args(zcmdbuf_opcode opcode);
bool zcmdbuf_ranges_overlap(const void *a, size_t a_size,
                            const void *b, size_t b_size);
void zcmdbuf_state_reset(zcmdbuf_state *state);
zcmdbuf_result zcmdbuf_state_check(const zcmdbuf_state *state,
                                   zcmdbuf_opcode opcode,
                                   const uint32_t args[ZCMDBUF_PACKET_ARGS]);
void zcmdbuf_state_apply(zcmdbuf_state *state, zcmdbuf_opcode opcode,
                         const uint32_t args[ZCMDBUF_PACKET_ARGS]);
bool zcmdbuf_state_redundant(const zcmdbuf_state *state,
                             zcmdbuf_opcode opcode,
                             const uint32_t args[ZCMDBUF_PACKET_ARGS]);

static inline void zcmdbuf_put32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
    out[2] = (uint8_t)(value >> 16);
    out[3] = (uint8_t)(value >> 24);
}

static inline uint32_t zcmdbuf_get32(const uint8_t *in)
{
    return (uint32_t)in[0] | ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
}

#endif

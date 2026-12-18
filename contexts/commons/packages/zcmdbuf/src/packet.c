/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcmdbuf_internal.h"

#include <string.h>

size_t zcmdbuf_opcode_args(zcmdbuf_opcode opcode)
{
    static const uint8_t counts[] = {
        0u, 1u, 1u, 2u, 3u, 3u, 4u, 3u, 4u, 3u, 3u, 0u, 4u
    };
    if ((unsigned)opcode >= sizeof(counts)) return 0u;
    return counts[(unsigned)opcode];
}

bool zcmdbuf_packet_write(uint8_t out[ZCMDBUF_PACKET_SIZE],
                          zcmdbuf_opcode opcode, const uint32_t *args,
                          size_t arg_count)
{
    uint8_t local[ZCMDBUF_PACKET_SIZE] = {0};
    size_t i;
    if (out == NULL) return false;
    if ((unsigned)opcode <= 0u || (unsigned)opcode > ZCMDBUF_OP_DRAW_INDEXED_INDIRECT)
        return false;
    if (arg_count != zcmdbuf_opcode_args(opcode)) return false;
    if (arg_count != 0u && args == NULL) return false;
    local[0] = (uint8_t)opcode;
    for (i = 0u; i < arg_count; ++i) zcmdbuf_put32(local + 4u + i * 4u, args[i]);
    memcpy(out, local, sizeof(local));
    return true;
}

bool zcmdbuf_packet_read(const uint8_t packet[ZCMDBUF_PACKET_SIZE],
                         zcmdbuf_packet *out)
{
    zcmdbuf_packet decoded = {0};
    size_t count;
    size_t i;
    if (packet == NULL || out == NULL) return false;
    decoded.opcode = (zcmdbuf_opcode)packet[0];
    if ((unsigned)decoded.opcode <= 0u ||
        (unsigned)decoded.opcode > ZCMDBUF_OP_DRAW_INDEXED_INDIRECT) return false;
    if (packet[1] != 0u || packet[2] != 0u || packet[3] != 0u) return false;
    for (i = 0u; i < ZCMDBUF_PACKET_ARGS; ++i)
        decoded.args[i] = zcmdbuf_get32(packet + 4u + i * 4u);
    count = zcmdbuf_opcode_args(decoded.opcode);
    for (i = count; i < ZCMDBUF_PACKET_ARGS; ++i)
        if (decoded.args[i] != 0u) return false;
    *out = decoded;
    return true;
}

void zcmdbuf_state_reset(zcmdbuf_state *state)
{
    memset(state, 0, sizeof(*state));
}

static bool is_indirect(zcmdbuf_opcode opcode)
{
    return opcode == ZCMDBUF_OP_DRAW_INDIRECT ||
           opcode == ZCMDBUF_OP_DRAW_INDEXED_INDIRECT;
}

static bool is_draw(zcmdbuf_opcode opcode)
{
    return opcode == ZCMDBUF_OP_DRAW_INDEXED || is_indirect(opcode);
}

static zcmdbuf_result check_pass(const zcmdbuf_state *state,
                                 zcmdbuf_opcode opcode)
{
    if (opcode == ZCMDBUF_OP_BEGIN_PASS && state->in_pass)
        return ZCMDBUF_ERROR_PASS_NESTED;
    if (opcode == ZCMDBUF_OP_END_PASS && !state->in_pass)
        return ZCMDBUF_ERROR_PASS_END;
    if (is_draw(opcode) && !state->in_pass)
        return ZCMDBUF_ERROR_DRAW_OUTSIDE;
    if (opcode == ZCMDBUF_OP_DISPATCH && state->in_pass)
        return ZCMDBUF_ERROR_DISPATCH_INSIDE;
    if ((opcode == ZCMDBUF_OP_BIND_VB || opcode == ZCMDBUF_OP_BIND_IB ||
         opcode == ZCMDBUF_OP_SET_SCISSOR) && !state->in_pass)
        return ZCMDBUF_ERROR_PASS_REQUIRED;
    return ZCMDBUF_OK;
}

static zcmdbuf_result check_scissor(const uint32_t *args)
{
    if (args[0] > UINT32_MAX - args[2] || args[1] > UINT32_MAX - args[3])
        return ZCMDBUF_ERROR_OVERFLOW;
    return ZCMDBUF_OK;
}

static zcmdbuf_result check_indexed(const zcmdbuf_state *state,
                                    const uint32_t *args)
{
    uint32_t end;
    uint32_t bytes;
    uint32_t width = state->ib.stride;
    if (!state->ib.bound) return ZCMDBUF_ERROR_INDEX_UNBOUND;
    if (args[0] == 0u) return ZCMDBUF_OK;
    if (args[1] > UINT32_MAX - args[0]) return ZCMDBUF_ERROR_OVERFLOW;
    end = args[1] + args[0];
    if (end > UINT32_MAX / width) return ZCMDBUF_ERROR_OVERFLOW;
    bytes = end * width;
    if (state->ib.offset > state->ib.size ||
        bytes > state->ib.size - state->ib.offset)
        return ZCMDBUF_ERROR_BUFFER_BOUNDS;
    return ZCMDBUF_OK;
}

static zcmdbuf_result check_indirect(const zcmdbuf_state *state,
                                     zcmdbuf_opcode opcode, const uint32_t *args)
{
    uint32_t span = ZCMDBUF_INDIRECT_RECORD_SIZE;
    uint32_t stride = args[3];
    if (opcode == ZCMDBUF_OP_DRAW_INDEXED_INDIRECT) {
        if (!state->ib.bound) return ZCMDBUF_ERROR_INDEX_UNBOUND;
        span = ZCMDBUF_INDEXED_INDIRECT_RECORD_SIZE;
        if (stride == 0u) stride = span;
    }
    if (stride < span) return ZCMDBUF_ERROR_ARGUMENT;
    if (args[1] > args[0]) return ZCMDBUF_ERROR_BUFFER_BOUNDS;
    if (args[2] > 1u) {
        uint32_t records = args[2] - 1u;
        if (records > (UINT32_MAX - span) / stride)
            return ZCMDBUF_ERROR_OVERFLOW;
        span += records * stride;
    }
    if (args[2] != 0u && span > args[0] - args[1])
        return ZCMDBUF_ERROR_BUFFER_BOUNDS;
    return ZCMDBUF_OK;
}

static zcmdbuf_result check_arguments(const zcmdbuf_state *state,
                                      zcmdbuf_opcode opcode,
                                      const uint32_t *args)
{
    if (opcode == ZCMDBUF_OP_BIND_DESC_SET &&
        args[0] >= ZCMDBUF_DESC_SET_COUNT) return ZCMDBUF_ERROR_ARGUMENT;
    if (opcode == ZCMDBUF_OP_BIND_VB) {
        if (args[2] == 0u) return ZCMDBUF_ERROR_ARGUMENT;
        if (args[1] > args[0]) return ZCMDBUF_ERROR_BUFFER_BOUNDS;
    }
    if (opcode == ZCMDBUF_OP_BIND_IB) {
        if (args[2] != 2u && args[2] != 4u) return ZCMDBUF_ERROR_ARGUMENT;
        if (args[1] > args[0]) return ZCMDBUF_ERROR_BUFFER_BOUNDS;
        if (args[1] % args[2] != 0u) return ZCMDBUF_ERROR_ARGUMENT;
    }
    if (opcode == ZCMDBUF_OP_SET_SCISSOR) return check_scissor(args);
    if (opcode == ZCMDBUF_OP_DRAW_INDEXED) return check_indexed(state, args);
    if (is_indirect(opcode)) return check_indirect(state, opcode, args);
    return ZCMDBUF_OK;
}

zcmdbuf_result zcmdbuf_state_check(const zcmdbuf_state *state,
                                   zcmdbuf_opcode opcode,
                                   const uint32_t args[ZCMDBUF_PACKET_ARGS])
{
    zcmdbuf_result result = check_pass(state, opcode);
    if (result != ZCMDBUF_OK) return result;
    if ((is_draw(opcode) || opcode == ZCMDBUF_OP_DISPATCH) && !state->pipeline_bound)
        return ZCMDBUF_ERROR_PIPELINE_UNBOUND;
    return check_arguments(state, opcode, args);
}

static void apply_binding(zcmdbuf_state *state, zcmdbuf_opcode opcode,
                          const uint32_t *args)
{
    zcmdbuf_binding *binding = opcode == ZCMDBUF_OP_BIND_VB ?
                               &state->vb : &state->ib;
    binding->size = args[0];
    binding->offset = args[1];
    binding->stride = args[2];
    binding->bound = true;
}

void zcmdbuf_state_apply(zcmdbuf_state *state, zcmdbuf_opcode opcode,
                         const uint32_t args[ZCMDBUF_PACKET_ARGS])
{
    if (opcode == ZCMDBUF_OP_BEGIN_PASS || opcode == ZCMDBUF_OP_END_PASS) {
        zcmdbuf_state_reset(state);
        state->in_pass = opcode == ZCMDBUF_OP_BEGIN_PASS;
        state->pass_id = state->in_pass ? args[0] : 0u;
    } else if (opcode == ZCMDBUF_OP_BIND_PIPELINE) {
        state->pipeline_bound = true;
        state->pipeline_id = args[0];
    } else if (opcode == ZCMDBUF_OP_BIND_DESC_SET) {
        state->desc_bound_mask |= UINT32_C(1) << args[0];
        state->desc_ids[args[0]] = args[1];
    } else if (opcode == ZCMDBUF_OP_BIND_VB || opcode == ZCMDBUF_OP_BIND_IB) {
        apply_binding(state, opcode, args);
    } else if (opcode == ZCMDBUF_OP_SET_SCISSOR) {
        state->scissor_bound = true;
        memcpy(state->scissor, args, sizeof(state->scissor));
    }
}

bool zcmdbuf_state_redundant(const zcmdbuf_state *state,
                             zcmdbuf_opcode opcode,
                             const uint32_t args[ZCMDBUF_PACKET_ARGS])
{
    if (opcode == ZCMDBUF_OP_BIND_PIPELINE)
        return state->pipeline_bound && state->pipeline_id == args[0];
    if (opcode == ZCMDBUF_OP_BIND_DESC_SET)
        return (state->desc_bound_mask & (UINT32_C(1) << args[0])) != 0u &&
               state->desc_ids[args[0]] == args[1];
    if (opcode == ZCMDBUF_OP_SET_SCISSOR)
        return state->scissor_bound &&
               memcmp(state->scissor, args, sizeof(state->scissor)) == 0;
    return false;
}

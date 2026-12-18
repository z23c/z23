/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcmdbuf_internal.h"

#include <string.h>

static zcmdbuf_result fail(zcmdbuf_encoder *encoder, zcmdbuf_result result)
{
    encoder->error = result;
    return result;
}

zcmdbuf_result zcmdbuf_encoder_init(zcmdbuf_encoder *encoder,
                                    void *storage, size_t capacity)
{
    if (encoder == NULL) return ZCMDBUF_ERROR_NULL;
    if (storage == NULL && capacity != 0u) return ZCMDBUF_ERROR_NULL;
    if (zcmdbuf_ranges_overlap(encoder, sizeof(*encoder), storage, capacity))
        return ZCMDBUF_ERROR_ALIAS;
    memset(encoder, 0, sizeof(*encoder));
    encoder->storage = storage;
    encoder->capacity = capacity;
    return ZCMDBUF_OK;
}

static void count_elision(zcmdbuf_encoder *encoder, zcmdbuf_opcode opcode)
{
    uint64_t *counter = &encoder->stats.scissor_elided;
    if (opcode == ZCMDBUF_OP_BIND_PIPELINE)
        counter = &encoder->stats.pipeline_elided;
    if (opcode == ZCMDBUF_OP_BIND_DESC_SET)
        counter = &encoder->stats.descriptor_elided;
    ++*counter;
    encoder->stats.saved_bytes += ZCMDBUF_PACKET_SIZE;
}

static zcmdbuf_result prepare(zcmdbuf_encoder *encoder,
                              zcmdbuf_opcode opcode, const uint32_t *args,
                              size_t arg_count,
                              uint32_t words[ZCMDBUF_PACKET_ARGS])
{
    size_t count = zcmdbuf_opcode_args(opcode);
    zcmdbuf_result result;
    if (encoder->error != ZCMDBUF_OK) return encoder->error;
    if ((unsigned)opcode <= 0u || (unsigned)opcode > ZCMDBUF_OP_DRAW_INDEXED_INDIRECT)
        return fail(encoder, ZCMDBUF_ERROR_OPCODE);
    if (arg_count != count) return fail(encoder, ZCMDBUF_ERROR_ARGUMENT);
    if (arg_count != 0u && args == NULL) return fail(encoder, ZCMDBUF_ERROR_NULL);
    if (encoder->length > encoder->capacity)
        return fail(encoder, ZCMDBUF_ERROR_SIZE);
    if (encoder->storage == NULL && encoder->capacity != 0u)
        return fail(encoder, ZCMDBUF_ERROR_SIZE);
    memset(words, 0, ZCMDBUF_PACKET_ARGS * sizeof(*words));
    if (arg_count != 0u) memcpy(words, args, arg_count * sizeof(*words));
    result = zcmdbuf_state_check(&encoder->state, opcode, words);
    if (result != ZCMDBUF_OK) return fail(encoder, result);
    return ZCMDBUF_OK;
}

zcmdbuf_result zcmdbuf_encoder_emit(zcmdbuf_encoder *encoder,
                                    zcmdbuf_opcode opcode,
                                    const uint32_t *args, size_t arg_count)
{
    uint32_t words[ZCMDBUF_PACKET_ARGS];
    zcmdbuf_result result;
    if (encoder == NULL) return ZCMDBUF_ERROR_NULL;
    result = prepare(encoder, opcode, args, arg_count, words);
    if (result != ZCMDBUF_OK) return result;
    if (zcmdbuf_state_redundant(&encoder->state, opcode, words)) {
        ++encoder->stats.requested;
        count_elision(encoder, opcode);
        return ZCMDBUF_OK;
    }
    if (encoder->length > encoder->capacity ||
        ZCMDBUF_PACKET_SIZE > encoder->capacity - encoder->length)
        return fail(encoder, ZCMDBUF_ERROR_FULL);
    if (!zcmdbuf_packet_write(encoder->storage + encoder->length,
                              opcode, words, arg_count))
        return fail(encoder, ZCMDBUF_ERROR_ARGUMENT);
    encoder->length += ZCMDBUF_PACKET_SIZE;
    zcmdbuf_state_apply(&encoder->state, opcode, words);
    ++encoder->stats.requested;
    ++encoder->stats.emitted;
    return ZCMDBUF_OK;
}

zcmdbuf_result zcmdbuf_encoder_finish(const zcmdbuf_encoder *encoder)
{
    if (encoder == NULL) return ZCMDBUF_ERROR_NULL;
    if (encoder->error != ZCMDBUF_OK) return encoder->error;
    if (encoder->state.in_pass) return ZCMDBUF_ERROR_PASS_UNCLOSED;
    return ZCMDBUF_OK;
}

bool zcmdbuf_encoder_stats(const zcmdbuf_encoder *encoder,
                           zcmdbuf_stats *stats)
{
    if (encoder == NULL || stats == NULL) return false;
    *stats = encoder->stats;
    return true;
}

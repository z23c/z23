/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcmdbuf_internal.h"

#include <string.h>

static zcmdbuf_result report_error(zcmdbuf_validation *report,
                                   size_t index, zcmdbuf_opcode opcode,
                                   zcmdbuf_result result)
{
    if (report != NULL) {
        report->packet_index = index;
        report->byte_offset = index * ZCMDBUF_PACKET_SIZE;
        report->opcode = opcode;
    }
    return result;
}

zcmdbuf_result zcmdbuf_validate(const void *stream, size_t length,
                                zcmdbuf_validation *report)
{
    const uint8_t *bytes = stream;
    zcmdbuf_state state;
    size_t count;
    size_t index;
    if (report != NULL) memset(report, 0, sizeof(*report));
    if (stream == NULL && length != 0u) return ZCMDBUF_ERROR_NULL;
    if (length % ZCMDBUF_PACKET_SIZE != 0u) {
        index = length / ZCMDBUF_PACKET_SIZE;
        return report_error(report, index, 0, ZCMDBUF_ERROR_TRUNCATED);
    }
    count = length / ZCMDBUF_PACKET_SIZE;
    zcmdbuf_state_reset(&state);
    for (index = 0u; index < count; ++index) {
        const uint8_t *raw = bytes + index * ZCMDBUF_PACKET_SIZE;
        zcmdbuf_packet packet;
        zcmdbuf_result result;
        zcmdbuf_opcode opcode = (zcmdbuf_opcode)raw[0];
        if ((unsigned)opcode <= 0u || (unsigned)opcode > ZCMDBUF_OP_DRAW_INDEXED_INDIRECT)
            return report_error(report, index, opcode, ZCMDBUF_ERROR_OPCODE);
        if (!zcmdbuf_packet_read(raw, &packet))
            return report_error(report, index, opcode, ZCMDBUF_ERROR_ARGUMENT);
        result = zcmdbuf_state_check(&state, packet.opcode, packet.args);
        if (result != ZCMDBUF_OK)
            return report_error(report, index, opcode, result);
        zcmdbuf_state_apply(&state, packet.opcode, packet.args);
    }
    if (state.in_pass)
        return report_error(report, count, ZCMDBUF_OP_BEGIN_PASS,
                            ZCMDBUF_ERROR_PASS_UNCLOSED);
    if (report != NULL) {
        report->packet_index = count;
        report->byte_offset = length;
    }
    return ZCMDBUF_OK;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcmdbuf/zcmdbuf.h"

#include <inttypes.h>
#include <stdio.h>

static int emit(zcmdbuf_encoder *enc, zcmdbuf_opcode op,
                const uint32_t *args, size_t count)
{
    zcmdbuf_result result = zcmdbuf_encoder_emit(enc, op, args, count);
    if (result == ZCMDBUF_OK) return 1;
    fprintf(stderr, "zcmdbuf: %s\n", zcmdbuf_status_string(result));
    return 0;
}

static int build_stream(zcmdbuf_encoder *enc)
{
    const uint32_t begin[] = {0};
    const uint32_t pipeline[] = {3};
    const uint32_t desc[] = {0, 9};
    const uint32_t vb[] = {1024, 0, 16};
    const uint32_t ib[] = {1024, 0, 4};
    const uint32_t scissor[] = {0, 0, 320, 200};
    const uint32_t draw[] = {3, 0, 1};
    return emit(enc, ZCMDBUF_OP_BEGIN_PASS, begin, 1) &&
           emit(enc, ZCMDBUF_OP_BIND_PIPELINE, pipeline, 1) &&
           emit(enc, ZCMDBUF_OP_BIND_DESC_SET, desc, 2) &&
           emit(enc, ZCMDBUF_OP_BIND_VB, vb, 3) &&
           emit(enc, ZCMDBUF_OP_BIND_IB, ib, 3) &&
           emit(enc, ZCMDBUF_OP_SET_SCISSOR, scissor, 4) &&
           emit(enc, ZCMDBUF_OP_DRAW_INDEXED, draw, 3) &&
           emit(enc, ZCMDBUF_OP_BIND_PIPELINE, pipeline, 1) &&
           emit(enc, ZCMDBUF_OP_BIND_DESC_SET, desc, 2) &&
           emit(enc, ZCMDBUF_OP_SET_SCISSOR, scissor, 4) &&
           emit(enc, ZCMDBUF_OP_DRAW_INDEXED, draw, 3) &&
           emit(enc, ZCMDBUF_OP_END_PASS, NULL, 0);
}

int main(void)
{
    uint8_t bytes[ZCMDBUF_PACKET_SIZE * 16];
    zcmdbuf_encoder enc;
    zcmdbuf_stats stats;
    uint64_t digest;
    if (zcmdbuf_encoder_init(&enc, bytes, sizeof(bytes)) != ZCMDBUF_OK) return 1;
    if (!build_stream(&enc)) return 1;
    if (zcmdbuf_validate(bytes, enc.length, NULL) != ZCMDBUF_OK ||
        !zcmdbuf_encoder_stats(&enc, &stats) ||
        !zcmdbuf_digest(bytes, enc.length, &digest)) return 1;
    printf("packets=%" PRIu64 " elided=%" PRIu64 " saved_bytes=%" PRIu64
           " digest=%016" PRIx64 "\n", stats.emitted,
           stats.pipeline_elided + stats.descriptor_elided + stats.scissor_elided,
           stats.saved_bytes, digest);
    return 0;
}

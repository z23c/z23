/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVISDRAW_TEST_SCENE_H
#define ZVISDRAW_TEST_SCENE_H

#include "zvisdraw/zvisdraw.h"

#undef NDEBUG
#include <assert.h>

enum { SCENE_COUNT = 2048, SCENE_BATCHES = 8, SCENE_W = 33, SCENE_H = 17 };

static const float identity_vp[16] = {
    1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1
};

typedef struct scene {
    zvisdraw_candidate input[SCENE_COUNT];
    zvisdraw_visibility mask[SCENE_COUNT];
    zrender_indirect_cmd draws[SCENE_COUNT];
    zvisdraw_batch batches[SCENE_BATCHES];
    uint8_t stream[(3 * SCENE_BATCHES + 3) * ZCMDBUF_PACKET_SIZE];
    float depth[2][SCENE_W * SCENE_H], mips[2][SCENE_W * SCENE_H];
} scene;

static inline void scene_init(scene *s, bool reverse)
{
    for (uint32_t i = 0; i < SCENE_COUNT; ++i) {
        uint32_t kind = (i / SCENE_BATCHES) % 8;
        float x = kind < 3 ? 2.0f : kind == 7 ? 0.50f : -0.50f;
        float y = (float)(i % 17) / 32 - 0.25f;
        float z = kind == 6 ? -0.5f : 0.5f;
        s->input[i] = (zvisdraw_candidate){
            .draw = {.min = {x, y, z}, .max = {x + 0.06f, y + 0.06f, z + 0.06f},
                     .cmd = {3, 1 + i % 3, i * 3, -(int32_t)i, i}},
            .batch = (i * 3) % SCENE_BATCHES,
        };
    }
    for (uint32_t i = 0; i < SCENE_BATCHES; ++i)
        s->batches[i] = (zvisdraw_batch){.pipeline = 10 + i / 2, .material = 20 + i};
    for (uint32_t i = 0; i < SCENE_W * SCENE_H; ++i) {
        s->depth[0][i] = 0.5f;
        s->depth[1][i] = i % SCENE_W < SCENE_W / 2 ? 0.5f : (reverse ? 0 : 1);
    }
}

static inline uint64_t check_draws(const scene *s, uint64_t digest)
{
    uint32_t position = 0;
    for (uint32_t b = 0; b < SCENE_BATCHES; ++b) {
        assert(s->batches[b].first == position && s->batches[b].count == 64);
        for (uint32_t i = 0; i < SCENE_COUNT; ++i) {
            const zvisdraw_candidate *c = &s->input[i];
            bool expected = (i / SCENE_BATCHES) % 8 >= 6;
            assert(s->mask[i].visible == expected);
            if (!expected || c->batch != b) continue;
            const zrender_indirect_cmd *draw = &s->draws[position++];
            assert(draw->index_count == c->draw.cmd.index_count);
            assert(draw->instance_count == c->draw.cmd.instance_count);
            assert(draw->first_index == c->draw.cmd.first_index);
            assert(draw->vertex_offset == c->draw.cmd.vertex_offset);
            assert(draw->first_instance == i);
            uint32_t words[] = {draw->index_count, draw->instance_count, draw->first_index,
                                (uint32_t)draw->vertex_offset, draw->first_instance};
            for (unsigned w = 0; w < sizeof(words) / sizeof(words[0]); ++w)
                digest = (digest ^ words[w]) * UINT64_C(1099511628211);
        }
    }
    assert(position == 512);
    return digest;
}

static inline void check_packets(const scene *s, size_t length)
{
    uint32_t pipeline = 0, material = 0, b = 0;
    for (size_t i = 0; i < length; i += ZCMDBUF_PACKET_SIZE) {
        zcmdbuf_packet packet;
        assert(zcmdbuf_packet_read(s->stream + i, &packet));
        if (packet.opcode == ZCMDBUF_OP_BIND_PIPELINE) pipeline = packet.args[0];
        if (packet.opcode == ZCMDBUF_OP_BIND_DESC_SET) {
            assert(packet.args[0] == 1);
            material = packet.args[1];
        }
        assert(packet.opcode != ZCMDBUF_OP_DRAW_INDIRECT);
        if (packet.opcode != ZCMDBUF_OP_DRAW_INDEXED_INDIRECT) continue;
        assert(b < SCENE_BATCHES);
        assert(s->batches[b].pipeline == pipeline && s->batches[b].material == material);
        assert(packet.args[0] == 512 * 20 + 4);
        assert(packet.args[1] == s->batches[b].first * 20 + 4);
        assert(packet.args[2] == s->batches[b].count && packet.args[3] == 20);
        ++b;
    }
    assert(b == SCENE_BATCHES);
}

static inline uint64_t run_scene(scene *s, bool reverse, zvisdraw_stats *stats)
{
    zvisdraw_view view;
    zrender_hiz hiz[2];
    zcmdbuf_encoder enc;
    uint64_t digest;
    scene_init(s, reverse);
    assert(zvisdraw_view_init(&view, identity_vp, (struct zmsh_vec3){0, 0, -1}));
    for (unsigned i = 0; i < 2; ++i)
        assert(zrender_hiz_build(&hiz[i], s->depth[i], SCENE_W, SCENE_H,
                                 reverse, s->mips[i], SCENE_W * SCENE_H));
    assert(zvisdraw_classify(&view, &hiz[0], s->input, SCENE_COUNT, s->mask));
    assert(zvisdraw_compact(&view, &hiz[1], s->input, SCENE_COUNT, s->mask,
                            s->batches, SCENE_BATCHES, s->draws, SCENE_COUNT, stats));
    assert(stats->total == SCENE_COUNT && stats->frustum_culled == 768);
    assert(stats->occluded == 768 && stats->emitted == 512);
    assert(stats->deferred == 1024 && stats->recovered == 256);
    assert(stats->draw_calls == SCENE_BATCHES && stats->reduction >= 0.60);
    assert(stats->draw_call_reduction == 1.0 - (double)SCENE_BATCHES / SCENE_COUNT);
    assert(zcmdbuf_encoder_init(&enc, s->stream, sizeof(s->stream)) == ZCMDBUF_OK);
    assert(zcmdbuf_encoder_emit(&enc, ZCMDBUF_OP_BEGIN_PASS, (uint32_t[]){0}, 1) == ZCMDBUF_OK);
    assert(zcmdbuf_encoder_emit(&enc, ZCMDBUF_OP_BIND_IB,
                                (uint32_t[]){SCENE_COUNT * 3 * 4, 0, 4}, 3) == ZCMDBUF_OK);
    assert(zvisdraw_emit(&enc, s->batches, SCENE_BATCHES, 1, stats->emitted * 20 + 4, 4)
           == ZCMDBUF_OK);
    assert(zcmdbuf_encoder_emit(&enc, ZCMDBUF_OP_END_PASS, NULL, 0) == ZCMDBUF_OK);
    assert(zcmdbuf_encoder_finish(&enc) == ZCMDBUF_OK);
    assert(zcmdbuf_validate(s->stream, enc.length, NULL) == ZCMDBUF_OK);
    check_packets(s, enc.length);
    assert(zcmdbuf_digest(s->stream, enc.length, &digest));
    return check_draws(s, digest);
}

#endif

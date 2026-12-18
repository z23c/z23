/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOG_SCENARIO_H
#define ZOG_SCENARIO_H

#include "zocclusiongpu/zocclusiongpu.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

#define SCENE_CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
        return false; \
    } \
} while (0)

enum { SCENE_COUNT = 120, SCENE_PIXELS = 64 * 37, SCENE_MIPS = 1024 };
enum { TEMPORAL_W = 63, TEMPORAL_H = 37, TEMPORAL_EYE_X = 2 };

static const float identity[16] = {
    1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1
};

static void digest_word(struct zcontract_digest *digest, uint32_t word)
{
    uint8_t bytes[] = {(uint8_t)word, (uint8_t)(word >> 8),
                       (uint8_t)(word >> 16), (uint8_t)(word >> 24)};
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

static float pixel_center(uint32_t pixel, uint32_t size)
{
    return (2.0 * pixel + 1) / size - 1;
}

static void raster_wall(float *depth, uint32_t w, uint32_t h, bool reverse,
                        float left, float right, float top, float wall_depth)
{
    for (uint32_t y = 0; y < h; ++y) {
        for (uint32_t x = 0; x < w; ++x) {
            float u = pixel_center(x, w), v = pixel_center(y, h);
            float d = u >= left && u <= right && v >= -top && v <= top ? wall_depth : 1;
            depth[(size_t)y * w + x] = reverse ? 1 - d : d;
        }
    }
}

static struct zcol_aabb city_box(unsigned i)
{
    float x = ((int)(i % 10) - 5) / 32.0f;
    float y = ((int)(i / 10 % 6) - 3) / 16.0f;
    float z = 0.25f;
    if (i >= 60 && i < 75)
        z = -0.75f;
    if (i >= 75 && i < 85)
        x = -0.61f;
    if (i >= 85 && i < 95)
        x = 0.61f;
    if (i >= 95 && i < 105)
        y = 0.67f;
    if (i >= 105)
        z = -1.0625f;
    return (struct zcol_aabb){{x - 0.04f, y - 0.04f, z},
                             {x + 0.04f, y + 0.04f, z + 0.125f}};
}

static bool pixel_shows(const float *depth, uint32_t w, uint32_t h,
                        uint32_t x, uint32_t y, bool reverse, struct zcol_aabb box)
{
    float u = pixel_center(x, w), v = pixel_center(y, h);
    if (u < box.min.x || u > box.max.x || v < box.min.y || v > box.max.y)
        return false;
    float d = depth[(size_t)y * w + x];
    float front = (1 + box.min.z) * 0.5f;
    return reverse ? 1 - front >= d : front <= d;
}

static bool oracle_visible(const float *depth, uint32_t w, uint32_t h,
                           bool reverse, struct zcol_aabb box)
{
    /* Orthographic rays intersect the box at the front face. Near-clipped
     * boxes are expected to pass through the conservative query unchanged. */
    if (box.min.z <= -1)
        return true;
    for (uint32_t y = 0; y < h; ++y)
        for (uint32_t x = 0; x < w; ++x)
            if (pixel_shows(depth, w, h, x, y, reverse, box))
                return true;
    return false;
}

static bool city(uint32_t w, uint32_t h, bool reverse, struct zcontract_digest *digest)
{
    float depth[SCENE_PIXELS], scratch[SCENE_MIPS];
    zog_hiz hiz;
    raster_wall(depth, w, h, reverse, -0.625f, 0.625f, 0.65625f, 0.25f);
    SCENE_CHECK(zog_build_hiz(&hiz, depth, w, h, reverse, scratch, SCENE_MIPS) == ZCONTRACT_OK);
    zog_view view = {.hiz = &hiz};
    memcpy(view.view_proj, identity, sizeof identity);
    unsigned culled = 0, false_culls = 0;
    for (unsigned i = 0; i < SCENE_COUNT; ++i) {
        struct zcol_aabb box = city_box(i);
        zog_visibility visible;
        SCENE_CHECK(zog_test_aabb(&view, &box, &visible) == ZCONTRACT_OK);
        bool exact = oracle_visible(depth, w, h, reverse, box);
        culled += visible == ZOG_HIZ_CULLED;
        false_culls += exact && visible != ZOG_VISIBLE;
        digest_word(digest, visible);
        digest_word(digest, exact);
    }
    printf("%ux%u %s: tested=%u hiz_culled=%u false_culls=%u\n",
           w, h, reverse ? "reverse" : "standard", SCENE_COUNT, culled, false_culls);
    SCENE_CHECK(culled >= 40 && false_culls == 0);
    return true;
}

static zog_view perspective(const zog_hiz *hiz, float eye_x)
{
    return (zog_view){.hiz = hiz, .view_proj = {
        1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1.25f, 1, -eye_x, 0, -2.25f, 0
    }};
}

static bool clip_pixel_ray(double slope, double min, double max, double *first, double *last)
{
    if (slope == 0)
        return min <= 0 && max >= 0;
    double a = min / slope, b = max / slope;
    *first = fmax(*first, fmin(a, b));
    *last = fmin(*last, fmax(a, b));
    return *first <= *last;
}

static bool temporal_pixel_shows(const float *depth, uint32_t x, uint32_t y,
                                 bool reverse, struct zcol_aabb box)
{
    /* The current camera ray is (eye_x + u*z, v*z, z).
     * Intersect it with the box over the camera's [1,9] depth range. */
    double u = (2.0 * x + 1) / TEMPORAL_W - 1;
    double v = (2.0 * y + 1) / TEMPORAL_H - 1;
    double first = fmax(1, box.min.z), last = fmin(9, box.max.z);
    if (first > last ||
        !clip_pixel_ray(u, box.min.x - TEMPORAL_EYE_X, box.max.x - TEMPORAL_EYE_X,
                        &first, &last) ||
        !clip_pixel_ray(v, box.min.y, box.max.y, &first, &last))
        return false;
    float front = (float)(1.125 * (1 - 1 / first));
    float d = depth[y * TEMPORAL_W + x];
    return reverse ? 1 - front >= d : front <= d;
}

static bool temporal_oracle_visible(const float *depth, bool reverse, struct zcol_aabb box)
{
    for (uint32_t y = 0; y < TEMPORAL_H; ++y)
        for (uint32_t x = 0; x < TEMPORAL_W; ++x)
            if (temporal_pixel_shows(depth, x, y, reverse, box))
                return true;
    return false;
}

static bool draw_present(const zrender_indirect_cmd *records, uint32_t count, uint32_t instance)
{
    for (uint32_t i = 0; i < count; ++i)
        if (records[i].first_instance == instance)
            return true;
    return false;
}

static bool packets_match(const uint8_t *packets, const zog_stats *stats,
                          struct zcontract_digest *digest)
{
    uint8_t stream[6 * ZCMDBUF_PACKET_SIZE];
    zcmdbuf_encoder encoder;
    uint32_t pass[] = {1}, pipeline[] = {2}, binding[] = {4096, 0, 4};
    SCENE_CHECK(zcmdbuf_encoder_init(&encoder, stream, sizeof stream) == ZCMDBUF_OK);
    SCENE_CHECK(zcmdbuf_encoder_emit(&encoder, ZCMDBUF_OP_BEGIN_PASS, pass, 1) == ZCMDBUF_OK);
    SCENE_CHECK(zcmdbuf_encoder_emit(&encoder, ZCMDBUF_OP_BIND_PIPELINE, pipeline, 1) == ZCMDBUF_OK);
    SCENE_CHECK(zcmdbuf_encoder_emit(&encoder, ZCMDBUF_OP_BIND_IB, binding, 3) == ZCMDBUF_OK);
    uint32_t draws = 0;
    for (uint32_t i = 0; i < stats->packet_count; ++i) {
        zcmdbuf_packet p;
        const uint8_t *data = packets + i * ZCMDBUF_PACKET_SIZE;
        SCENE_CHECK(zcmdbuf_packet_read(data, &p));
        SCENE_CHECK(p.opcode == ZCMDBUF_OP_DRAW_INDEXED_INDIRECT);
        SCENE_CHECK(p.args[0] == 20 * stats->visible && p.args[1] == 20 * draws);
        uint32_t expected = i == 0 && stats->phase1_visible
            ? stats->phase1_visible : stats->phase2_rescued;
        SCENE_CHECK(p.args[2] == expected);
        SCENE_CHECK(p.args[3] == ZCMDBUF_INDEXED_INDIRECT_RECORD_SIZE);
        SCENE_CHECK(zcmdbuf_encoder_emit(&encoder, p.opcode, p.args, 4) == ZCMDBUF_OK);
        draws += p.args[2];
        (void)zcontract_digest_update(digest, data, ZCMDBUF_PACKET_SIZE);
    }
    SCENE_CHECK(zcmdbuf_encoder_emit(&encoder, ZCMDBUF_OP_END_PASS, NULL, 0) == ZCMDBUF_OK);
    SCENE_CHECK(zcmdbuf_validate(stream, encoder.length, NULL) == ZCMDBUF_OK);
    SCENE_CHECK(draws == stats->visible);
    return true;
}

static bool temporal(bool reverse, struct zcontract_digest *digest)
{
    enum { W = TEMPORAL_W, H = TEMPORAL_H };
    float past_depth[SCENE_PIXELS], past_scratch[SCENE_MIPS];
    float now_depth[SCENE_PIXELS], now_scratch[SCENE_MIPS];
    zog_hiz past_hiz, now_hiz;
    raster_wall(past_depth, W, H, reverse, -0.625f, 0.625f, 0.625f, 0.5625f);
    SCENE_CHECK(zog_build_hiz(&past_hiz, past_depth, W, H, reverse,
                              past_scratch, SCENE_MIPS) == ZCONTRACT_OK);
    zog_view past = perspective(&past_hiz, 0), now = perspective(NULL, TEMPORAL_EYE_X);
    zog_candidate items[] = {
        {{{1.625f, -0.125f, 4}, {1.875f, 0.125f, 4.25f}}, {15, 2, 11, -4, 21}},
        {{{1.25f, -0.125f, 1.5f}, {1.375f, 0.125f, 1.75f}}, {12, 3, 22, 5, 22}},
        {{{-1.125f, -0.125f, 4}, {-0.875f, 0.125f, 4.25f}}, {24, 1, 33, 0, 23}},
        {{{20, -0.125f, 4}, {21, 0.125f, 4.25f}}, {30, 1, 44, 0, 24}},
    };
    zrender_indirect_cmd records[2];
    uint8_t packets[2 * ZCMDBUF_PACKET_SIZE];
    zog_output output = {records, 2, packets, sizeof packets};
    zog_stats phase1, final;
    SCENE_CHECK(zog_cull_phase1(&past, &now, items, 4, &output, &phase1) == ZCONTRACT_OK);
    SCENE_CHECK(phase1.phase1_deferred == 2 && phase1.visible == 1 && phase1.packet_count == 1);
    SCENE_CHECK(records[0].first_instance == 22);

    /* At z=2, moving the eye right by 2 moves the wall one NDC unit left.
     * At z=4, the car only moves half a unit and its front is now to the right. */
    raster_wall(now_depth, W, H, reverse, -1.625f, -0.375f, 0.625f, 0.5625f);
    SCENE_CHECK(zog_build_hiz(&now_hiz, now_depth, W, H, reverse,
                              now_scratch, SCENE_MIPS) == ZCONTRACT_OK);
    now.hiz = &now_hiz;
    SCENE_CHECK(zog_cull_and_pack(&past, &now, items, 4, &output, &final) == ZCONTRACT_OK);
    SCENE_CHECK(final.tested == 4 && final.frustum_culled == 1 && final.hiz_culled == 1);
    SCENE_CHECK(final.phase2_rescued == 1 && final.visible == 2 && final.packet_count == 2);
    SCENE_CHECK(final.phase1_deferred == phase1.phase1_deferred);
    SCENE_CHECK(temporal_oracle_visible(now_depth, reverse, items[0].bounds));
    unsigned false_culls = 0;
    for (size_t i = 0; i < sizeof items / sizeof items[0]; ++i)
        false_culls += temporal_oracle_visible(now_depth, reverse, items[i].bounds) &&
                       !draw_present(records, final.visible, items[i].draw.first_instance);
    SCENE_CHECK(false_culls == 0);
    SCENE_CHECK(memcmp(&records[0], &items[1].draw, sizeof records[0]) == 0);
    SCENE_CHECK(memcmp(&records[1], &items[0].draw, sizeof records[1]) == 0);
    SCENE_CHECK(packets_match(packets, &final, digest));
    digest_word(digest, records[0].first_instance);
    digest_word(digest, records[1].first_instance);
    printf("%s temporal: phase1_deferred=%u phase2_rescued=%u draws=%u false_culls=%u\n",
           reverse ? "reverse" : "standard", final.phase1_deferred,
           final.phase2_rescued, final.visible, false_culls);
    SCENE_CHECK(zog_cull_and_pack(&past, &now, items, 1, &output, &final) == ZCONTRACT_OK);
    SCENE_CHECK(final.phase1_visible == 0 && final.phase2_rescued == 1 && final.packet_count == 1);
    SCENE_CHECK(memcmp(&records[0], &items[0].draw, sizeof records[0]) == 0);
    SCENE_CHECK(packets_match(packets, &final, digest));
    return true;
}

static bool scenario(struct zcontract_digest *digest)
{
    zcontract_digest_init(digest);
    return city(64, 36, false, digest) && city(63, 37, false, digest) &&
           city(64, 36, true, digest) && city(63, 37, true, digest) &&
           temporal(false, digest) && temporal(true, digest);
}
#endif

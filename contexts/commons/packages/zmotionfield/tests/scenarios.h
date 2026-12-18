/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMF_SCENARIOS_H
#define ZMF_SCENARIOS_H

#include "zmotionfield/zmotionfield.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

static void require(bool condition, const char *label)
{
    if (condition) return;
    fprintf(stderr, "scenario failed (%s)\n", label);
    exit(EXIT_FAILURE);
}

static void hash_value(uint64_t *digest, double value)
{
    uint32_t quantized = (uint32_t)(int32_t)lround(value * 10000);
    for (unsigned i = 0; i < 4; ++i) {
        *digest = (*digest ^ (uint8_t)quantized) * UINT64_C(1099511628211);
        quantized >>= 8;
    }
}

static const zmf_matrix identity = {{
    1, 0, 0, 0,
    0, 1, 0, 0,
    0, 0, 1, 0,
    0, 0, 0, 1
}};

static const struct zdn_temporal_cfg temporal = {
    .alpha_min = .1f, .alpha_max = .85f, .depth_rel_thresh = .05f,
    .normal_cos_thresh = .8f, .variance_gamma = 1, .max_history = 32
};

static void expect_motion(uint64_t *digest, zmf_motion p, double du, double dv,
                          double tolerance, const char *label)
{
    require(p.valid && fabs(p.uv.x - du) <= tolerance && fabs(p.uv.y - dv) <= tolerance,
            label);
    hash_value(digest, p.uv.x);
    hash_value(digest, p.uv.y);
}

static void motion_scenario(uint64_t *digest)
{
    /* W = Z. A quarter turn and an X translation make the two NDC axes differ. */
    zmf_matrix projection = identity;
    projection.m[14] = 1;
    projection.m[15] = 0;
    zmf_transforms vp = {projection, projection};
    zmf_transforms model = {identity, identity};
    zsk_vec3 p = {.5f, .25f, 2};
    expect_motion(digest, zmf_motion_camera(&vp, p), 0, 0, 1e-6, "static camera");

    vp.current = (zmf_matrix){{
        0, -1, 0, .25f,
        1,  0, 0, 0,
        0,  0, 1, 0,
        0,  0, 1, 0
    }};
    expect_motion(digest, zmf_motion_camera(&vp, p), -.125, -.0625, 1e-4, "camera turn");
    model.current.m[3] = .5f;
    model.current.m[7] = -.5f;
    expect_motion(digest, zmf_motion_rigid(&vp, &model, p), 0, -.1875, 1e-4, "rigid");

    model.current = identity;
    zmf_wind wind = {.amplitude = {.25f, .5f, 0}, .angular_frequency = 1,
                     .current_time = 1.5707963267948966, .previous_time = 0};
    expect_motion(digest, zmf_motion_vegetation(&vp, &model, p, wind),
                  -.25, -.125, 1e-4, "wind phase");

    const zsk_bone old_bones[] = {
        {.rotation = {0, 0, 0, 1}}, {.rotation = {0, 0, 0, 1}}
    };
    const zsk_bone new_bones[] = {
        {.rotation = {0, 0, 1, 0}, .translation = {1, 0, 0}},
        {.rotation = {0, 0, 0, 1}, .translation = {0, .5f, 0}}
    };
    const zsk_influence weights = {.bone = {0, 1}, .weight = {21845, 43690}};
    const zsk_rig previous = {old_bones, 2, &weights}, current = {new_bones, 2, &weights};
    expect_motion(digest, zmf_motion_skinned(&vp, &model, p, &current, &previous),
                  -.125 - 1.0/24, -.0625, 1e-4, "two-bone skinning");
}

static zmf_pixel pixel(float luma, float depth, uint32_t id)
{
    return (zmf_pixel){{luma, luma, luma}, {depth, {0, 0, 1}, id}, 8};
}

static void expect_color(const zmf_pixel *p, const zmf_pixel *expected, const char *label)
{
    for (unsigned c = 0; c < 3; ++c)
        require(fabsf(p->rgb[c] - expected->rgb[c]) <= 1e-6f, label);
}

static void temporal_scenario(uint64_t *digest)
{
    enum { W = 4 };
    const zmf_pixel cur[W] = {
        pixel(.9f, 5, 1), pixel(.8f, 5, 1), pixel(.1f, 2, 2), pixel(1, 5, 1)
    };
    const zmf_pixel prev[W] = {
        pixel(.9f, 5, 1), pixel(.1f, 2, 2), pixel(1, 5, 1), pixel(1, 5, 1)
    };
    const zmf_motion motion[W] = {
        {{0, 0}, true}, {{0, 0}, true}, {{.25f, 0}, true}, {{0, 0}, true}
    };
    zmf_pixel next[W];
    zmf_history mask[W];
    require(zmf_resolve_frame(W, 1, W, cur, prev, motion, false, &temporal, next, mask),
            "foreground resolve");
    require(!mask[1].valid && mask[1].confidence == 0 && next[1].age == 1, "disocclusion");
    expect_color(&next[1], &cur[1], "uncovered background");
    require(mask[2].valid && next[2].age > 1, "moving foreground history");
    expect_color(&next[2], &cur[2], "foreground edge color");
    for (unsigned i = 0; i < W; ++i) {
        hash_value(digest, next[i].rgb[0]);
        hash_value(digest, mask[i].confidence);
    }

    require(zmf_resolve_frame(W, 1, W, cur, prev, NULL, true, &temporal, next, mask),
            "camera cut resolve");
    for (unsigned i = 0; i < W; ++i) {
        require(!mask[i].valid && mask[i].confidence == 0 && next[i].age == 1, "cut reset");
        expect_color(&next[i], &cur[i], "cut color");
        hash_value(digest, next[i].rgb[0]);
    }
}

static void chroma_scenario(uint64_t *digest)
{
    enum { W = 3 };
    zmf_pixel current[W] = {pixel(0, 1, 1), pixel(0, 1, 1), pixel(0, 1, 1)};
    const zmf_pixel previous[W] = {pixel(1, 1, 1), pixel(1, 1, 1), pixel(1, 1, 1)};
    const zmf_motion still = {{0, 0}, true};
    const zmf_motion motion[W] = {still, still, still};
    zmf_pixel next[W];
    current[0].rgb[0] = 1;
    current[1].rgb[1] = 1;
    current[2].rgb[2] = 1;
    require(zmf_resolve_frame(W, 1, W, current, previous, motion, false, &temporal, next, NULL),
            "chroma resolve");
    /* The neighborhood has Y values 1/4, 1/2, 1/4. White history has zero
       chroma inside both bounds, and its Y clips to mean plus one sigma. */
    double blended_gray = (1.0 / 3 + sqrt(1.0 / 72)) * 8 / 9;
    zmf_pixel expected = pixel((float)blended_gray, 1, 1);
    expected.rgb[1] = (float)(blended_gray + 1.0 / 9);
    expect_color(&next[1], &expected, "YCoCg variance and history weight");
    require(next[1].age == 9, "history age advances");
    for (unsigned c = 0; c < 3; ++c)
        hash_value(digest, next[1].rgb[c]);
}

static void vertical_scenario(uint64_t *digest)
{
    enum { W = 4, H = 3, N = W * H, CENTER = W + 2, CORNER = N - 1 };
    zmf_pixel current[N], previous[N], next[N];
    zmf_motion motion[N] = {0};
    zmf_history mask[N];
    for (unsigned y = 0; y < H; ++y) {
        for (unsigned x = 0; x < W; ++x) {
            unsigned i = y * W + x;
            current[i] = pixel((float)i, 1, 1);
            previous[i] = pixel((float)(2 * x + y), 1, 1);
        }
    }
    previous[CENTER].surface.object_id = 2;
    previous[2 * W].surface.object_id = 2;
    previous[W + 3] = pixel(20, 1, 1);
    previous[N - 2] = pixel(21, 1, 1);
    previous[CORNER] = pixel(22, 1, 1);
    motion[2] = motion[CENTER] = motion[CORNER] = (zmf_motion){{.0625f, .25f}, true};

    struct zdn_temporal_cfg cfg = temporal;
    cfg.alpha_min = cfg.alpha_max = .5f;
    require(zmf_resolve_frame(W, H, N, current, previous, motion, false, &cfg, next, mask),
            "2-D resolve");

    /* A quarter column and three quarters of a row back. The center's
       history taps are 2, 4, 3, and a rejected tap, with weights 3, 9, 1, 3
       out of 16. The surviving average 45/13 needs no clipping. */
    const double weight = .5 * 13 / 16;
    zmf_pixel center = pixel((float)(6 + weight * (45.0 / 13 - 6)), 1, 1);
    /* The corner also rejects one tap of weight 3/16. History clips to
       mean plus one sigma of the four in-bounds current values 6, 7, 10, 11. */
    zmf_pixel corner = pixel((float)(11 + weight * (8.5 + sqrt(17.0) / 2 - 11)), 1, 1);
    for (unsigned i = 0; i < N; ++i) {
        bool reused = i == CENTER || i == CORNER;
        const zmf_pixel *expected = i == CENTER ? &center : i == CORNER ? &corner : &current[i];
        expect_color(&next[i], expected, "2-D reprojected color");
        require(mask[i].valid == reused && mask[i].confidence == (reused ? 13.0f / 16 : 0),
                "2-D history coverage");
        require(next[i].age == (reused ? 9 : 1), "2-D history age");
        hash_value(digest, next[i].rgb[0]);
        hash_value(digest, mask[i].confidence);
    }
}

static uint64_t scenario_digest(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    motion_scenario(&digest);
    temporal_scenario(&digest);
    chroma_scenario(&digest);
    vertical_scenario(&digest);
    return digest;
}

#endif

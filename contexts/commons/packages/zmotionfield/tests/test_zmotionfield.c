/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenarios.h"

#include <float.h>

static void expect_invalid_motion(zmf_motion motion, const char *label)
{
    require(!motion.valid && motion.uv.x == 0 && motion.uv.y == 0, label);
}

static void invalid_motion(void)
{
    const zmf_transforms transforms = {identity, identity};
    const zsk_vec3 p = {1, 2, 3};
    expect_invalid_motion(zmf_motion_camera(NULL, p), "missing view projection");
    expect_invalid_motion(zmf_motion_rigid(&transforms, NULL, p), "missing model");

    const zsk_bone unit = {.rotation = {0, 0, 0, 1}};
    const zsk_bone nonunit = {.rotation = {0, 0, 0, 2}};
    const zsk_influence full = {.weight = {ZSK_WEIGHT_ONE}};
    const zsk_influence empty = {0};
    const zsk_rig good = {&unit, 1, &full};
    const zsk_rig bad_rotation = {&nonunit, 1, &full};
    const zsk_rig bad_weight = {&unit, 1, &empty};
    expect_invalid_motion(zmf_motion_skinned(&transforms, &transforms, p, &bad_rotation, &good),
                          "non-unit current bone rotation");
    expect_invalid_motion(zmf_motion_skinned(&transforms, &transforms, p, &good, &bad_weight),
                          "previous skinning failure");
}

static void invalid_geometry(void)
{
    zmf_matrix projection = identity;
    projection.m[14] = 1;
    projection.m[15] = 0;
    zmf_transforms vp = {projection, projection};
    zmf_motion bad = zmf_motion_camera(&vp, (zsk_vec3){0, 0, -1});
    expect_invalid_motion(bad, "behind eye");
    bad = zmf_motion_camera(&vp, (zsk_vec3){0, 0, 0});
    expect_invalid_motion(bad, "zero W");
    bad = zmf_motion_camera(&vp, (zsk_vec3){NAN, 0, 1});
    expect_invalid_motion(bad, "invalid coordinates");

    zmf_surface a = {4, {0, 0, 2}, 1};
    zmf_surface b = a;
    ztaa_vec uv = {.5f, .5f};
    zmf_history m = zmf_evaluate_disocclusion(a, b, uv, false, &temporal);
    require(m.valid && m.confidence == 1, "matching history");
    b.depth = 4.1f;
    m = zmf_evaluate_disocclusion(a, b, uv, false, &temporal);
    require(m.valid && m.confidence > 0 && m.confidence < 1, "depth confidence");
    b.depth = 5;
    require(!zmf_evaluate_disocclusion(a, b, uv, false, &temporal).valid, "depth mismatch");
    b = a;
    b.normal.z = -2;
    require(!zmf_evaluate_disocclusion(a, b, uv, false, &temporal).valid, "normal mismatch");
    b = a;
    b.object_id++;
    require(!zmf_evaluate_disocclusion(a, b, uv, false, &temporal).valid, "ID mismatch");
    require(!zmf_evaluate_disocclusion(a, a, (ztaa_vec){1, .5f}, false, &temporal).valid,
            "outside history");
    require(!zmf_evaluate_disocclusion(a, a, (ztaa_vec){-.125f, .5f}, false, &temporal).valid,
            "negative history U");
    require(!zmf_evaluate_disocclusion(a, a, (ztaa_vec){.5f, -.125f}, false, &temporal).valid,
            "negative history V");
    require(!zmf_evaluate_disocclusion(a, a, uv, true, &temporal).valid, "explicit cut");
}

static void depth_boundary(void)
{
    const zmf_surface a = {8, {0, 0, 1}, 1}, b = {7, {0, 0, 1}, 1};
    const ztaa_vec uv = {.5f, .5f};
    struct zdn_temporal_cfg cfg = temporal;
    cfg.depth_rel_thresh = .125f;
    zmf_history history = zmf_evaluate_disocclusion(a, b, uv, false, &cfg);
    require(!history.valid && history.confidence == 0, "depth error equals threshold");
    cfg.depth_rel_thresh = 0;
    history = zmf_evaluate_disocclusion(a, a, uv, false, &cfg);
    require(!history.valid && history.confidence == 0, "zero depth threshold rejects exact match");
}

static void subpixel_history(void)
{
    const zmf_pixel current[] = {pixel(.2f, 1, 1), pixel(.6f, 1, 1), pixel(.9f, 1, 1)};
    zmf_pixel previous[] = {pixel(1, 1, 2), pixel(.2f, 1, 1), pixel(.2f, 1, 1)};
    const zmf_motion motion[] = {{{0, 0}, true}, {{.125f, 0}, true}, {{0, 0}, true}};
    zmf_pixel next[3], alternate[3];
    zmf_history mask[3];
    require(zmf_resolve_frame(3, 1, 3, current, previous, motion, false, &temporal, next, mask),
            "subpixel resolve");
    require(mask[1].valid && fabsf(mask[1].confidence - .625f) < 1e-6f, "bilinear coverage");
    require(next[1].rgb[0] < current[1].rgb[0] && next[1].rgb[0] > previous[1].rgb[0],
            "clipped adaptive blend");
    previous[0].rgb[0] = FLT_MAX;
    require(zmf_resolve_frame(3, 1, 3, current, previous, motion, false, &temporal, alternate, NULL),
            "subpixel resolve with outlier");
    expect_color(&next[1], &alternate[1], "wrong-object bilinear tap has no effect");
}

static void radiance_limits(void)
{
    zmf_pixel input = {{NAN, -1, INFINITY}, {1, {0, 0, 1}, 1}, 0};
    zmf_pixel result;
    require(!zmf_resolve_frame(1, 1, 0, &input, NULL, NULL, false, &temporal, &result, NULL),
            "short frame");
    require(!zmf_resolve_frame(1, 1, 1, &input, NULL, NULL, false, &temporal, &input, NULL),
            "alias rejected");
    require(!zmf_resolve_frame(1, 1, 1, &input, &result, NULL, true, &temporal, &result, NULL),
            "previous and output alias rejected on cut");
    require(zmf_resolve_frame(1, 1, 1, &input, NULL, NULL, false, &temporal, &result, NULL),
            "first frame");
    require(result.rgb[0] == 0 && result.rgb[1] == 0 && result.rgb[2] == FLT_MAX, "finite radiance");
}

static void expect_invalid_config(const struct zdn_temporal_cfg *cfg, const char *label)
{
    const zmf_pixel input = pixel(1, 1, 1);
    zmf_pixel result = pixel(2, 1, 1);
    require(!zmf_resolve_frame(1, 1, 1, &input, NULL, NULL, false, cfg, &result, NULL), label);
    require(result.rgb[0] == 2 && result.age == 8, "invalid config leaves output intact");
}

static void invalid_resolve(void)
{
    struct zdn_temporal_cfg cfg = temporal;
    expect_invalid_config(NULL, "missing resolve config");
    cfg.depth_rel_thresh = -.125f;
    expect_invalid_config(&cfg, "negative depth threshold");
    cfg.depth_rel_thresh = INFINITY;
    expect_invalid_config(&cfg, "nonfinite depth threshold");
    cfg = temporal;
    cfg.normal_cos_thresh = -2;
    expect_invalid_config(&cfg, "normal threshold below range");
    cfg.normal_cos_thresh = 2;
    expect_invalid_config(&cfg, "normal threshold above range");
    cfg = temporal;
    cfg.alpha_min = -.125f;
    expect_invalid_config(&cfg, "negative minimum alpha");
    cfg.alpha_min = 1;
    expect_invalid_config(&cfg, "minimum alpha exceeds maximum");
    cfg = temporal;
    cfg.alpha_max = 1.125f;
    expect_invalid_config(&cfg, "maximum alpha exceeds one");
    cfg = temporal;
    cfg.variance_gamma = -.125f;
    expect_invalid_config(&cfg, "negative variance gamma");
    cfg.variance_gamma = INFINITY;
    expect_invalid_config(&cfg, "nonfinite variance gamma");
    cfg = temporal;
    cfg.max_history = 0;
    expect_invalid_config(&cfg, "zero maximum history");

    const zmf_pixel input = pixel(1, 1, 1);
    zmf_pixel result = pixel(2, 1, 1);
    require(!zmf_resolve_frame(1, 1, 1, &input, &input, NULL, false, &temporal, &result, NULL),
            "history reuse requires motion");
    require(result.rgb[0] == 2 && result.age == 8, "missing motion leaves output intact");
}

static void temporal_consumers(void)
{
    enum { W = 3 };
    ztaa_vec reprojection = zmf_reprojection_pixels((zmf_motion){{.25f, -.25f}, true}, 4, 8);
    require(reprojection.x == -1 && reprojection.y == 2, "backward pixel units");
    zmb_vec forward = zmf_blur_velocity((zmf_motion){{.25f, -.25f}, true}, 4, 8);
    require(forward.x == 1 && forward.y == -2, "forward pixel units");

    const zmf_motion shifts[W] = {{{0, 0}, true}, {{.333333333f, 0}, true}, {{0, 0}, true}};
    const ztaa_config taa = {.width = W, .height = 1, .scale_half = 2, .gamma = 2,
                             .depth_limit = .1f, .velocity_limit = 2, .history_weight = .75f};
    ztaa_pixel input[W] = {{{0}, .5f, {0, 0}}, {{.5f}, .5f, {0, 0}}, {{1}, .5f, {0, 0}}};
    ztaa_pixel previous[W] = {{{.25f}, .5f, {0, 0}}, {{.9f}, .5f, {0, 0}}, {{1}, .5f, {0, 0}}};
    ztaa_pixel result[W];
    float offsets[2 * W];
    for (unsigned i = 0; i < W; ++i) {
        input[i].motion = zmf_reprojection_pixels(shifts[i], W, 1);
        offsets[2 * i] = input[i].motion.x;
        offsets[2 * i + 1] = input[i].motion.y;
    }
    require(ztaa_resolve(taa, input, W, previous, result, W), "temporal filter input");
    require(result[1].rgb[0] < input[1].rgb[0], "temporal filter samples the previous left pixel");

    const float depth[] = {1, 1, 1}, normals[] = {0, 0, 1, 0, 0, 1, 0, 0, 1};
    const float rgb[] = {0, 0, 0, .5f, 0, 0, 1, 0, 0};
    const float old_rgb[] = {.25f, 0, 0, .9f, 0, 0, 1, 0, 0};
    const uint16_t age[] = {8, 8, 8};
    const struct zdn_gbuffer now = {W, 1, depth, normals, offsets};
    const struct zdn_gbuffer old = {W, 1, depth, normals, NULL};
    float denoised[3 * W], variance[W];
    uint16_t history[W];
    require(zdn_temporal_reproject(rgb, old_rgb, &now, &old, age, &temporal,
                                   denoised, history, variance), "denoiser motion plane");
    require(denoised[3] < rgb[3] && history[1] == 9, "denoiser reprojection");
}

static void blur_consumer(void)
{
    enum { W = 3, H = 3, N = W * H };
    const zmb_settings settings = {.width = W, .height = H, .tile = 3, .pairs = 2,
                                   .radius = 3, .shutter = 360, .depth_range = 1};
    zmb_pixel input[N] = {0};
    zmb_vec work[N + 2];
    zmb_rgb output[N];
    for (unsigned i = 0; i < N; ++i) {
        input[i].depth = 1;
        input[i].object = zmf_blur_velocity((zmf_motion){{1, 0}, true}, W, H);
    }
    input[W + 1].color = (zmb_rgb){1, .5, .25};
    require(zmb_render(settings, input, N, work, N + 2, output, N), "blur consuming velocity");
    /* At radius 1.5, each adjacent tap weighs 8/3 against self-weight 4/3.
       The center has two adjacent taps; each side has one. */
    const double expected[N] = {0, 0, 0, 2.0 / 3, 1.0 / 5, 2.0 / 3, 0, 0, 0};
    for (unsigned i = 0; i < N; ++i) {
        double r = expected[i];
        require(fabs(output[i].r - r) <= 1e-9 && fabs(output[i].g - r / 2) <= 1e-9
                && fabs(output[i].b - r / 4) <= 1e-9, "RGB blur spreads along motion only");
    }
}

int main(void)
{
    uint64_t digest = scenario_digest();
    require(digest == UINT64_C(0xb777a8e7880141a2), "golden scenario digest");
    invalid_motion();
    invalid_geometry();
    depth_boundary();
    subpixel_history();
    radiance_limits();
    invalid_resolve();
    temporal_consumers();
    blur_consumer();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

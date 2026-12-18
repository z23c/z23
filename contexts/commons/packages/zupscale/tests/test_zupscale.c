/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "../app/fixture.h"

static struct fixture f;

static void test_cycle(unsigned width)
{
    const unsigned phases = (unsigned)fmin(64, ceil(8 * (width / 100.0) * (width / 100.0)));
    double x = 0, y = 0;
    for (unsigned i = 0; i < phases; ++i) {
        struct zup_jitter a, b;
        assert(zup_jitter_sample(100, width, i, &a) == ZCONTRACT_OK);
        assert(zup_jitter_sample(100, width, i + phases, &b) == ZCONTRACT_OK);
        assert(a.x == b.x && a.y == b.y && a.phases == phases);
        assert(a.x >= -0.5f && a.x < 0.5f && a.y >= -0.5f && a.y < 0.5f);
        x += a.x;
        y += a.y;
    }
    assert(fabs(x / phases) < 0.01 && fabs(y / phases) < 0.01);
}

static void test_jitter(void)
{
    for (unsigned width = 100; width <= 400; ++width)
        test_cycle(width);
    struct zup_jitter j;
    assert(zup_jitter_sample(1, 1, 0, &j) == ZCONTRACT_OK);
    assert(j.x == 0.375f && fabs(j.y - (5.0 / 9 - 0.5)) < 1e-8);
}

static void test_color(void)
{
    const struct zup_color rgb = {8, 0.125, 0.5};
    const struct zup_color c = zup_ycocg_to_rgb(zup_rgb_to_ycocg(rgb));
    assert(c.y == rgb.y && c.co == rgb.co && c.cg == rgb.cg);
    const struct zup_color clipped = zup_clip_aabb((struct zup_color){4, -2, 1},
                                                  (struct zup_color){0},
                                                  (struct zup_color){1, 1, 1});
    assert(clipped.y == 1 && clipped.co == -0.5 && clipped.cg == 0.25);
    const struct zup_color flat = zup_clip_aabb((struct zup_color){4, -2, 1},
                                               (struct zup_color){1, 1, 1},
                                               (struct zup_color){0});
    assert(flat.y == 1 && flat.co == 1 && flat.cg == 1);
}

static void test_dilation(void)
{
    struct zup_config cfg = zup_default_config(3, 3, 3, 3);
    float depth[9] = {0.9f, 0.9f, 0.9f, 0.9f, 0.8f, 0.2f, 0.9f, 0.9f, 0.9f};
    const float motion[18] = {[8] = 7, [9] = 8, [10] = -2, [11] = 3};
    const struct zup_frame_io io = {
        .depth = depth, .depth_capacity = 9, .motion = motion, .motion_capacity = 18,
    };
    struct zup_motion vector;
    assert(zup_dilate_velocity(&cfg, &io, 1, 1, &vector) == ZCONTRACT_OK);
    assert(vector.x == -2 && vector.y == 3);
    for (unsigned i = 0; i < 9; ++i)
        depth[i] = 1 - depth[i];
    cfg.reverse_z = true;
    assert(zup_dilate_velocity(&cfg, &io, 1, 1, &vector) == ZCONTRACT_OK);
    assert(vector.x == -2 && vector.y == 3);
}

static double check_wake(unsigned frame, const struct zup_frame_io *io)
{
    double squared = 0;
    const unsigned left = 6 + 4 * frame;
    for (unsigned y = 15; y < 33; ++y) {
        for (unsigned x = left - 4; x < left; ++x) {
            const size_t i = y * DW + x;
            const double err = f.output[3 * i] - texture(x + 0.5, y + 0.5);
            squared += err * err;
            assert(f.output[3 * i] < 0.16f);
            assert(io->next_history.data[5 * i + 4] == 0);
        }
        assert(f.output[3 * (y * DW + left)] > 0.94f);
        assert(f.output[3 * (y * DW + left + 11)] > 0.94f);
    }
    return sqrt(squared / 72);
}

static void test_moving_occluder(void)
{
    memset(&f, 0, sizeof(f));
    const struct zup_config cfg = zup_default_config(SW, SH, DW, DH);
    struct zup_stats stats;
    double worst = 0;
    for (unsigned frame = 0; frame < 12; ++frame) {
        struct zup_frame_io io = fixture_io(&f, frame);
        /* Keep the jitter inside both sides of the aligned silhouette. */
        struct zup_jitter j;
        assert(zup_jitter_sample(SW, DW, frame, &j) == ZCONTRACT_OK);
        io.jitter_x = 0.45f * j.x;
        io.jitter_y = 0.45f * j.y;
        render_mover(&f, frame, &io);
        assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
        if (frame) {
            assert(stats.disoccluded >= 80);
            worst = fmax(worst, check_wake(frame, &io));
        }
    }
    assert(worst < 0.012);
    fprintf(stderr, "moving wake worst RMSE %.6f\n", worst);
}

static void test_reset_and_offscreen(void)
{
    const struct zup_config cfg = zup_default_config(1, 1, 1, 1);
    float rgb[3] = {8, 0, 0}, depth = 0.25f, motion[2] = {0}, reactive = 1;
    float previous[5], next[5], out[3];
    struct zup_frame_io io = {
        .rgb = rgb, .rgb_capacity = 3, .depth = &depth, .depth_capacity = 1,
        .motion = motion, .motion_capacity = 2, .next_history = {previous, 5},
        .output = out, .output_capacity = 3, .reset_history = true,
    };
    struct zup_stats stats;
    assert(zup_history_required_floats(1, 1) == 5);
    assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
    assert(fabs(out[0] - 8) < 1e-5 && out[1] < 1e-5 && out[2] < 1e-5);
    io.prev_history = io.next_history;
    io.next_history = (struct zup_history){next, 5};
    memset(rgb, 0, sizeof(rgb));
    rgb[1] = 0.4f;
    const float old_red = previous[0];
    previous[0] = NAN;
    assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
    assert(out[0] < 1e-5 && fabs(out[1] - 0.4) < 1e-5 && out[2] < 1e-5);
    previous[0] = old_red;
    io.reset_history = false;
    io.reactive = &reactive;
    io.reactive_capacity = 1;
    assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
    assert(out[0] < 1e-5 && fabs(out[1] - 0.4) < 1e-5 && out[2] < 1e-5);
    assert(stats.disoccluded == 0);
    motion[0] = FLT_MAX;
    assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
    assert(stats.disoccluded == 1 && next[4] == 0);
}

static void test_reactive_and_sharpen(void)
{
    struct zup_config cfg = zup_default_config(3, 3, 3, 3);
    float rgb[27], depth[9] = {0}, motion[18] = {0}, reactive[9] = {0};
    float previous[45], next[45], out[27];
    struct zup_frame_io io = {
        .rgb = rgb, .rgb_capacity = 27, .depth = depth, .depth_capacity = 9,
        .motion = motion, .motion_capacity = 18, .next_history = {previous, 45},
        .output = out, .output_capacity = 27, .reset_history = true,
    };
    for (unsigned i = 0; i < 27; ++i)
        rgb[i] = 0.7f;
    struct zup_stats stats;
    cfg.sharpness = 0;
    assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
    io.prev_history = io.next_history;
    io.next_history = (struct zup_history){next, 45};
    io.reset_history = false;
    for (unsigned i = 9; i < 18; ++i)
        rgb[i] = i < 12 ? 0.1f : 0.3f;
    assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
    assert(out[12] > 0.45f);
    io.reactive = reactive;
    io.reactive_capacity = 9;
    reactive[4] = 1;
    assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
    assert(fabs(out[12] - 0.3) < 1e-6);
    cfg.sharpness = 0.5f;
    io.reset_history = true;
    assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
    assert(out[12] > 0.1f && out[12] < 0.29f);
}

static void rejected(const struct zup_config *cfg, const struct zup_frame_io *io,
                     enum zcontract_err expected)
{
    struct zup_stats stats = {9, 8, 7};
    assert(zup_resolve(cfg, io, &stats) == expected);
    assert(stats.pixels == 9 && stats.disoccluded == 8 && stats.history_clipped == 7);
    for (unsigned i = 0; i < 3 * DN; ++i)
        assert(f.output[i] == -7);
    for (unsigned i = 0; i < 5 * DN; ++i)
        assert(f.history[0][i] == -11);
}

static void test_invalid_values(struct zup_config cfg, struct zup_frame_io io)
{
    float *cells[] = {f.input, f.depth, f.motion, f.reactive, f.history[1]};
    for (size_t i = 0; i < sizeof(cells) / sizeof(*cells); ++i) {
        *cells[i] = NAN;
        rejected(&cfg, &io, ZCONTRACT_OUT_OF_RANGE);
        *cells[i] = INFINITY;
        rejected(&cfg, &io, ZCONTRACT_OUT_OF_RANGE);
        *cells[i] = 0;
    }
    io.jitter_x = NAN;
    rejected(&cfg, &io, ZCONTRACT_OUT_OF_RANGE);
}

static void test_invalid_buffers(struct zup_config cfg, struct zup_frame_io io)
{
    struct zup_frame_io bad = io;
    const float **const required[] = {&bad.rgb, &bad.depth, &bad.motion};
    for (size_t i = 0; i < sizeof(required) / sizeof(*required); ++i) {
        *required[i] = nullptr;
        rejected(&cfg, &bad, ZCONTRACT_INVALID_ARG);
        bad = io;
    }
    size_t *const capacities[] = {
        &bad.rgb_capacity, &bad.depth_capacity, &bad.motion_capacity, &bad.reactive_capacity,
        &bad.output_capacity, &bad.prev_history.capacity, &bad.next_history.capacity,
    };
    for (size_t i = 0; i < sizeof(capacities) / sizeof(*capacities); ++i) {
        --*capacities[i];
        rejected(&cfg, &bad, ZCONTRACT_CAPACITY);
        bad = io;
    }
    bad.prev_history = io.next_history;
    rejected(&cfg, &bad, ZCONTRACT_INVALID_ARG);
    bad.prev_history.data = f.history[0] + 1;
    rejected(&cfg, &bad, ZCONTRACT_INVALID_ARG);
    bad = io;
    bad.output = f.history[0];
    rejected(&cfg, &bad, ZCONTRACT_INVALID_ARG);
}

static void test_invalid(void)
{
    memset(&f, 0, sizeof(f));
    for (unsigned i = 0; i < 3 * DN; ++i)
        f.output[i] = -7;
    for (unsigned i = 0; i < 5 * DN; ++i)
        f.history[0][i] = -11;
    struct zup_config cfg = zup_default_config(SW, SH, DW, DH);
    struct zup_frame_io io = fixture_io(&f, 0);
    io.reset_history = false;
    io.reactive = f.reactive;
    io.reactive_capacity = SN;
    rejected(nullptr, &io, ZCONTRACT_INVALID_ARG);
    rejected(&cfg, nullptr, ZCONTRACT_INVALID_ARG);
    assert(zup_resolve(&cfg, &io, nullptr) == ZCONTRACT_INVALID_ARG);
    test_invalid_buffers(cfg, io);
    test_invalid_values(cfg, io);
    cfg.src_w = DW + 1;
    rejected(&cfg, &io, ZCONTRACT_OUT_OF_RANGE);
    cfg.src_w = 1;
    rejected(&cfg, &io, ZCONTRACT_OUT_OF_RANGE);
    cfg.src_w = 0;
    rejected(&cfg, &io, ZCONTRACT_INVALID_ARG);
    assert(zup_history_required_floats(0, DH) == 0);
    assert(zup_history_required_floats(UINT32_MAX, UINT32_MAX) == 0);
}

int main(void)
{
    test_jitter();
    test_color();
    test_dilation();
    test_moving_occluder();
    test_reset_and_offscreen();
    test_reactive_and_sharpen();
    test_invalid();
    memset(&f, 0, sizeof(f));
    const struct benchmark b = fixture_benchmark(&f);
    assert(b.upscale.psnr_db - b.bilinear.psnr_db >= 2.5);
    assert(b.digest == UINT64_C(0x8c6adf892874fd09));
    for (unsigned i = 1; i < FRAMES; ++i)
        assert(b.psnr[i] > b.psnr[i - 1]);
    printf("%016" PRIx64 "\n", b.digest);
    return 0;
}

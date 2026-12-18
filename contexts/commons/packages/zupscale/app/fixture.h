/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZUP_FIXTURE_H
#define ZUP_FIXTURE_H

#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <zupscale/zupscale.h>

enum { SW = 32, SH = 24, DW = 64, DH = 48, SN = SW * SH, DN = DW * DH, FRAMES = 16 };

struct fixture {
    float input[3 * SN], depth[SN], motion[2 * SN], reactive[SN];
    float history[2][5 * DN], output[3 * DN], reference[3 * DN], baseline[3 * DN];
};

struct benchmark {
    struct zup_quality upscale, bilinear;
    double psnr[FRAMES];
    uint64_t digest;
};

static inline struct zup_frame_io fixture_io(struct fixture *f, unsigned frame)
{
    return (struct zup_frame_io){
        .rgb = f->input, .rgb_capacity = 3 * SN, .depth = f->depth, .depth_capacity = SN,
        .motion = f->motion, .motion_capacity = 2 * SN,
        .prev_history = {f->history[1u - frame % 2], 5 * DN},
        .next_history = {f->history[frame % 2], 5 * DN},
        .output = f->output, .output_capacity = 3 * DN, .reset_history = frame == 0,
    };
}

static inline double pattern(double x, double y)
{
    const int a = (int)floor((x + 0.3) / 3.5), b = (int)floor((y + 0.45) / 3.5);
    const double checker = (a + b) % 2 ? 0.75 : 0.12;
    return y < 0.55 * x + 5.3 ? checker : 0.94 - checker;
}

static inline void fixture_sample(float *rgb, double x, double y, double footprint)
{
    double total = 0;
    for (int j = 0; j < 8; ++j) {
        for (int i = 0; i < 8; ++i)
            total += pattern(x + ((i + 0.5) / 8 - 0.5) * footprint,
                             y + ((j + 0.5) / 8 - 0.5) * footprint);
    }
    rgb[0] = (float)(total / 64);
    rgb[1] = (float)(0.05 + 0.83 * total / 64);
    rgb[2] = (float)(0.11 + 0.69 * total / 64);
}

static inline void render_static(struct fixture *f, double jx, double jy)
{
    for (unsigned y = 0; y < SH; ++y) {
        for (unsigned x = 0; x < SW; ++x)
            fixture_sample(f->input + 3 * (y * SW + x), 2 * (x + 0.5 + jx),
                           2 * (y + 0.5 + jy), 0.75);
    }
}

static inline unsigned edge(int x, int n)
{
    return x < 0 ? 0u : (unsigned)(x < n ? x : n - 1);
}

static inline void bilinear(struct fixture *f)
{
    for (unsigned y = 0; y < DH; ++y) {
        for (unsigned x = 0; x < DW; ++x) {
            const double u = (x + 0.5) * 0.5 - 0.5, v = (y + 0.5) * 0.5 - 0.5;
            const int ix = (int)floor(u), iy = (int)floor(v);
            const unsigned x0 = edge(ix, SW), x1 = edge(ix + 1, SW);
            const unsigned y0 = edge(iy, SH), y1 = edge(iy + 1, SH);
            const double tx = u - ix, ty = v - iy;
            for (unsigned c = 0; c < 3; ++c) {
                const double a = f->input[3 * (y0 * SW + x0) + c];
                const double b = f->input[3 * (y0 * SW + x1) + c];
                const double d = f->input[3 * (y1 * SW + x0) + c];
                const double e = f->input[3 * (y1 * SW + x1) + c];
                f->baseline[3 * (y * DW + x) + c] =
                    (float)((a * (1 - tx) + b * tx) * (1 - ty) + (d * (1 - tx) + e * tx) * ty);
            }
        }
    }
}

static inline struct benchmark fixture_benchmark(struct fixture *f)
{
    const struct zup_config cfg = zup_default_config(SW, SH, DW, DH);
    struct zup_stats stats = {.pixels = DN};
    struct benchmark b = {0};
    for (unsigned y = 0; y < DH; ++y) {
        for (unsigned x = 0; x < DW; ++x)
            fixture_sample(f->reference + 3 * (y * DW + x), x + 0.5, y + 0.5, 1);
    }
    render_static(f, 0, 0);
    bilinear(f);
    assert(zup_metrics(f->baseline, 3 * DN, f->reference, 3 * DN, &stats, 1,
                       &b.bilinear) == ZCONTRACT_OK);
    for (unsigned frame = 0; frame < FRAMES; ++frame) {
        struct zup_frame_io io = fixture_io(f, frame);
        struct zup_jitter j;
        assert(zup_jitter_sample(SW, DW, frame, &j) == ZCONTRACT_OK);
        io.jitter_x = j.x;
        io.jitter_y = j.y;
        render_static(f, j.x, j.y);
        assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
        assert(zup_metrics(f->output, 3 * DN, f->reference, 3 * DN, &stats, 1,
                           &b.upscale) == ZCONTRACT_OK);
        b.psnr[frame] = b.upscale.psnr_db;
    }
    assert(zup_frame_digest(f->output, 3 * DN, DN, &b.digest) == ZCONTRACT_OK);
    return b;
}

static inline float texture(double x, double y)
{
    return (float)(0.10 + 0.024 * sin(0.32 * x) + 0.017 * cos(0.41 * y));
}

static inline void render_mover(struct fixture *f, unsigned frame, const struct zup_frame_io *io)
{
    const double left = 6 + 4 * frame;
    for (unsigned y = 0; y < SH; ++y) {
        for (unsigned x = 0; x < SW; ++x) {
            const size_t i = y * SW + x;
            const double px = 2 * (x + 0.5 + io->jitter_x), py = 2 * (y + 0.5 + io->jitter_y);
            const bool front = px >= left && px < left + 12 && py >= 14 && py < 34;
            const float color = front ? 0.95f : texture(px, py);
            f->depth[i] = front ? 0.15f : 0.8f;
            f->motion[2 * i] = front ? -2 : 0;
            for (unsigned c = 0; c < 3; ++c)
                f->input[3 * i + c] = color;
        }
    }
}

#endif

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <stdalign.h>
#include <stdint.h>
#include <string.h>

#include "zautoexpose/zautoexpose.h"

static struct zae_params params(void)
{
    struct zae_params value;
    assert(zae_params_init(&value) == ZCONTRACT_OK);
    return value;
}

static void fill(float *rgb, uint32_t n, float value)
{
    uint32_t i;
    for (i = 0; i < n; ++i)
        rgb[i] = value;
}

static void uniform_luminance(void)
{
    enum { N = 8 };
    float dim[N * N * 3];
    float bright[N * N * 3];
    struct zae_params setup = params();
    struct zae_histogram low;
    struct zae_histogram high;
    double luma;
    int used = 0;
    int i;
    fill(dim, N * N * 3u, 0.25f);
    fill(bright, N * N * 3u, 0.5f);
    setup.low_percentile = 0.0f;
    setup.high_percentile = 1.0f;
    setup.key_value = 0.25f;
    assert(zae_build_histogram(dim, N, N, &setup, &low) == ZCONTRACT_OK);
    assert(zae_build_histogram(bright, N, N, &setup, &high) == ZCONTRACT_OK);
    luma = 0.2126 * 0.25 + 0.7152 * 0.25 + 0.0722 * 0.25;
    assert(fabs((double)low.avg_lum - luma) <= luma * 1e-5);
    assert(fabs((double)high.avg_lum - 2.0 * luma) <= 2.0 * luma * 1e-5);
    assert(fabs((double)high.target_ev - (double)low.target_ev - 1.0) < 1e-5);
    for (i = 0; i < ZAE_HIST_BINS; ++i)
        used += low.bin_weight[i] != 0.0;
    assert(used == 1);
}

static void adaptation(void)
{
    struct zae_params setup = params();
    struct zae_state up = {0.0f, 0.0f, 1.0f};
    struct zae_state down = {0.0f, 0.0f, 1.0f};
    struct zae_state cut = {0.0f, 0.0f, 1.0f};
    struct zae_state held = {1.0f, 0.0f, 1.0f};
    setup.adapt_up_rate = 4.0f;
    setup.adapt_down_rate = 0.25f;
    assert(zae_adapt_step(&up, 4.0f, 0.5f, false, &setup) == ZCONTRACT_OK);
    assert(zae_adapt_step(&down, -4.0f, 0.5f, false, &setup) == ZCONTRACT_OK);
    assert(up.adapted_ev > -down.adapted_ev * 2.0f);
    assert(up.adapted_ev < 4.0f);
    assert(down.adapted_ev < 0.0f);
    assert(zae_adapt_step(&cut, 3.0f, 0.0f, true, &setup) == ZCONTRACT_OK);
    assert(cut.adapted_ev == 3.0f);
    assert(cut.exposure_scale == exp2f(-3.0f));
    assert(zae_adapt_step(&held, 6.0f, 0.0f, false, &setup) == ZCONTRACT_OK);
    assert(held.adapted_ev == 1.0f);
    assert(held.exposure_scale == exp2f(-1.0f));
}

static float at(const float *rgb, uint32_t width, uint32_t x, uint32_t y, uint32_t channel)
{
    return rgb[((size_t)y * width + x) * 3u + channel];
}

static void flare(void)
{
    enum { W = 9, H = 9 };
    float src[W * H * 3];
    float dst[W * H * 3];
    float plain[W * H * 3];
    struct zae_params setup = params();
    uint32_t x = 1;
    uint32_t y = 4;
    uint32_t mirror_x = W - 1u - x;
    uint32_t mirror_y = H - 1u - y;
    fill(src, W * H * 3u, 0.0f);
    src[(y * W + x) * 3u] = 10.0f;
    src[(y * W + x) * 3u + 1u] = 10.0f;
    src[(y * W + x) * 3u + 2u] = 10.0f;
    setup.flare_threshold = 1.0f;
    setup.flare_intensity = 1.0f;
    setup.ghost_count = 3u;
    setup.ghost_dispersal = 1.0f;
    assert(zae_apply_exposure_and_flare(src, dst, W, H, 1.0f, &setup) == ZCONTRACT_OK);
    assert(mirror_x == 7u && mirror_y == 4u);
    assert(at(dst, W, mirror_x, mirror_y, 1) > 1.0f);
    assert(at(dst, W, mirror_x, mirror_y, 1) > at(dst, W, mirror_x, mirror_y, 0));
    assert(at(dst, W, mirror_x, mirror_y, 1) != at(dst, W, mirror_x, mirror_y, 2));
    assert(at(dst, W, mirror_x, mirror_y, 1) > at(dst, W, 0, 4, 1));
    assert(at(dst, W, 0, 0, 0) == 0.0f);
    assert(at(dst, W, 0, 0, 1) == 0.0f);
    assert(at(dst, W, 0, 0, 2) == 0.0f);
    setup.flare_threshold = 100.0f;
    assert(zae_apply_exposure_and_flare(src, plain, W, H, 1.0f, &setup) == ZCONTRACT_OK);
    assert(memcmp(plain, src, sizeof src) == 0);
    setup.flare_threshold = 1.0f;
    fill(src, W * H * 3u, 0.25f);
    assert(zae_apply_exposure_and_flare(src, plain, W, H, 2.0f, &setup) == ZCONTRACT_OK);
    assert(plain[0] == 0.5f);
    assert(plain[sizeof src / sizeof src[0] - 1u] == 0.5f);
}

static void untouched(enum zcontract_err err, const void *data, size_t bytes, const void *prior)
{
    assert(err != ZCONTRACT_OK);
    assert(memcmp(data, prior, bytes) == 0);
}

static void fail_closed(void)
{
    struct zae_params setup = params();
    struct zae_histogram hist;
    struct zae_histogram prior_hist;
    struct zae_state state = {1.0f, 2.0f, 3.0f};
    struct zae_state prior_state;
    float image[12];
    float dest[12];
    float prior_dest[12];
    uint64_t digest = UINT64_C(0x1234567890abcdef);
    uint64_t prior_digest = digest;
    unsigned char overlay[sizeof(struct zae_histogram) + 64];
    fill(image, 12, 0.2f);
    memset(&hist, 0x5a, sizeof hist);
    prior_hist = hist;
    memset(dest, 0x5a, sizeof dest);
    memcpy(prior_dest, dest, sizeof dest);
    prior_state = state;
    untouched(zae_build_histogram(NULL, 2, 2, &setup, &hist), &hist, sizeof hist, &prior_hist);
    untouched(zae_build_histogram(image, 0, 2, &setup, &hist), &hist, sizeof hist, &prior_hist);
    untouched(zae_build_histogram(image, 2, 0, &setup, &hist), &hist, sizeof hist, &prior_hist);
    image[1] = -1.0f;
    untouched(zae_build_histogram(image, 2, 2, &setup, &hist), &hist, sizeof hist, &prior_hist);
    image[1] = nanf("");
    untouched(zae_build_histogram(image, 2, 2, &setup, &hist), &hist, sizeof hist, &prior_hist);
    image[1] = INFINITY;
    untouched(zae_build_histogram(image, 2, 2, &setup, &hist), &hist, sizeof hist, &prior_hist);
    image[1] = 0.2f;
    setup.low_percentile = 0.99f;
    untouched(zae_build_histogram(image, 2, 2, &setup, &hist), &hist, sizeof hist, &prior_hist);
    setup = params();
    setup.high_percentile = setup.low_percentile;
    untouched(zae_build_histogram(image, 2, 2, &setup, &hist), &hist, sizeof hist, &prior_hist);
    setup = params();
    setup.key_value = 0.0f;
    untouched(zae_build_histogram(image, 2, 2, &setup, &hist), &hist, sizeof hist, &prior_hist);
    setup = params();
    setup.ev_min = 4.0f;
    setup.ev_max = -4.0f;
    untouched(zae_build_histogram(image, 2, 2, &setup, &hist), &hist, sizeof hist, &prior_hist);
    setup = params();
    setup.ghost_count = 0u;
    untouched(zae_build_histogram(image, 2, 2, &setup, &hist), &hist, sizeof hist, &prior_hist);
    setup = params();
    setup.adapt_up_rate = -2.0f;
    untouched(zae_adapt_step(&state, 0.0f, 0.1f, false, &setup), &state, sizeof state, &prior_state);
    setup = params();
    untouched(zae_adapt_step(&state, nanf(""), 0.1f, true, &setup), &state, sizeof state, &prior_state);
    untouched(zae_adapt_step(&state, 1.0f, -0.1f, false, &setup), &state, sizeof state, &prior_state);
    state.adapted_ev = -1.0e20f;
    prior_state = state;
    untouched(zae_adapt_step(&state, -1.0e20f, 0.0f, true, &setup), &state, sizeof state,
              &prior_state);
    state = prior_state;
    state.adapted_ev = 1.0f;
    prior_state = state;
    {
        float prior_image[12];
        alignas(struct zae_histogram) unsigned char prior_overlay[sizeof overlay];
        memcpy(prior_image, image, sizeof image);
        untouched(zae_apply_exposure_and_flare(image, image + 1, 2, 2, 1.0f, &setup), image,
                  sizeof image, prior_image);
        untouched(zae_apply_exposure_and_flare(image, dest, 2, 2, -1.0f, &setup), dest, sizeof dest,
                  prior_dest);
        image[0] = -0.5f;
        untouched(zae_apply_exposure_and_flare(image, dest, 2, 2, 1.0f, &setup), dest, sizeof dest,
                  prior_dest);
        image[0] = 0.2f;
        untouched(zae_image_digest(NULL, 2, 2, &digest), &digest, sizeof digest, &prior_digest);
        untouched(zae_image_digest(image, 0, 2, &digest), &digest, sizeof digest, &prior_digest);
        image[2] = nanf("");
        untouched(zae_image_digest(image, 2, 2, &digest), &digest, sizeof digest, &prior_digest);
        memset(overlay, 0xa5, sizeof overlay);
        memcpy(prior_overlay, overlay, sizeof overlay);
        untouched(zae_build_histogram((float *)overlay, 2, 2, &setup,
                                      (struct zae_histogram *)overlay),
                  overlay, sizeof overlay, prior_overlay);
        memcpy(prior_image, image, sizeof image);
        untouched(zae_image_digest(image, 2, 2, &digest), image, sizeof image, prior_image);
    }
}

static void digest_pin(void)
{
    float zeros[3] = {0.0f, 0.0f, 0.0f};
    float neg_zeros[3] = {-0.0f, -0.0f, -0.0f};
    float rgb[12] = {0.0f, -0.0f, 1.0f, 0.5f, 0.25f, 0.0f};
    uint64_t digest = UINT64_C(0xaaaaaaaaaaaaaaaa);
    uint64_t other = 0;
    uint64_t prior = digest;
    assert(zae_image_digest(zeros, 1, 1, &digest) == ZCONTRACT_OK);
    assert(zae_image_digest(neg_zeros, 1, 1, &other) == ZCONTRACT_OK);
    assert(digest == other);
    digest = prior;
    assert(zae_image_digest(rgb, 2, 2, &digest) == ZCONTRACT_OK);
    assert(digest == UINT64_C(0xc5bae56d6c0fe3f1));
}

int main(void)
{
    uniform_luminance();
    adaptation();
    flare();
    fail_closed();
    digest_pin();
    return 0;
}
